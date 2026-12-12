//! Official age CCTV corpus, run independently through the buffered and STREAM APIs.
//!
//! This revision has no SSH vectors, so both feature sets run the entire corpus.

use std::{
    cell::Cell,
    fmt::Write as _,
    fs,
    io::{self, Read, Write},
    path::Path,
};

use flate2::bufread::ZlibDecoder;
use neotales_age::{AgeArmor, AgeArmorReader, AgeDecryptReader, AgeError, AgeFile, AgeIdentity};
use sha2::{Digest, Sha256};

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Success,
    NoMatch,
    HmacFailure,
    HeaderFailure,
    PayloadFailure,
    ArmorFailure,
}

struct Vector<'a> {
    expected: Outcome,
    hash: Option<&'a str>,
    identities: Vec<AgeIdentity>,
    armored: bool,
    compressed: bool,
    bytes: Vec<u8>,
}

impl<'a> Vector<'a> {
    fn parse(bytes: &'a [u8]) -> Self {
        let end = bytes
            .windows(2)
            .position(|pair| pair == b"\n\n")
            .expect("metadata separator");
        let (mut expected, mut hash) = (None, None);
        let (mut armored, mut compressed) = (false, false);
        let mut identities = Vec::new();
        for line in std::str::from_utf8(&bytes[..end])
            .expect("UTF-8 metadata")
            .lines()
        {
            let (key, value) = line.split_once(": ").expect("metadata field");
            match key {
                "expect" => {
                    assert!(expected.is_none());
                    expected = Some(match value {
                        "success" => Outcome::Success,
                        "no match" => Outcome::NoMatch,
                        "HMAC failure" => Outcome::HmacFailure,
                        "header failure" => Outcome::HeaderFailure,
                        "payload failure" => Outcome::PayloadFailure,
                        "armor failure" => Outcome::ArmorFailure,
                        _ => panic!("unknown expected outcome"),
                    });
                }
                "payload" => {
                    assert!(
                        hash.is_none()
                            && value.len() == 64
                            && value.bytes().all(|b| b.is_ascii_hexdigit())
                    );
                    hash = Some(value);
                }
                "identity" => {
                    identities.push(AgeIdentity::from_private_key(value).expect("vector key"));
                }
                "passphrase" => {
                    identities
                        .push(AgeIdentity::from_passphrase(value).expect("vector passphrase"));
                }
                "armored" => {
                    assert!(!armored && value == "yes");
                    armored = true;
                }
                "compressed" => {
                    assert!(!compressed && value == "zlib");
                    compressed = true;
                }
                "file key" | "comment" => {}
                _ => panic!("unknown vector metadata key: {key}"),
            }
        }
        let expected = expected.expect("expected outcome");
        if identities.is_empty() {
            // The empty and armor_empty vectors test parsing, not the API's
            // credential precondition. Give both lanes an unrelated key.
            assert!(matches!(
                expected,
                Outcome::HeaderFailure | Outcome::ArmorFailure
            ));
            identities.push(AgeIdentity::from_x25519_bytes([0x5a; 32]));
        }
        assert_eq!(
            hash.is_some(),
            matches!(expected, Outcome::Success | Outcome::PayloadFailure)
        );
        let file = &bytes[end + 2..];
        let bytes = if compressed {
            let mut decoder = ZlibDecoder::new(file);
            let mut ciphertext = Vec::new();
            decoder.read_to_end(&mut ciphertext).expect("zlib data");
            assert!(
                decoder.into_inner().is_empty(),
                "unexpected bytes after zlib stream"
            );
            ciphertext
        } else {
            file.to_vec()
        };
        Self {
            expected,
            hash,
            identities,
            armored,
            compressed,
            bytes,
        }
    }
}

#[derive(Default)]
struct Released {
    bytes: usize,
    digest: Sha256,
}

impl Write for Released {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes += bytes.len();
        self.digest.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn header_error(error: &AgeError) -> Outcome {
    match error {
        AgeError::NoMatchingIdentity => Outcome::NoMatch,
        AgeError::InvalidMac => Outcome::HmacFailure,
        AgeError::InvalidHeader(_)
        | AgeError::InvalidFormat(_)
        | AgeError::Truncated
        | AgeError::LimitExceeded(_)
        | AgeError::MixedScrypt
        | AgeError::InvalidWorkFactor
        | AgeError::ScryptWorkFactorTooLarge(_) => Outcome::HeaderFailure,
        other => panic!("unexpected error during header/recipient processing: {other:?}"),
    }
}

fn stream_from(
    vector: &Vector<'_>,
    input: impl Read,
    armor_failed: &Cell<bool>,
    released: &mut Released,
) -> (Outcome, Option<AgeError>) {
    match AgeDecryptReader::new(input, &vector.identities) {
        Err(error) if armor_failed.get() => (Outcome::ArmorFailure, Some(error)),
        Err(error) => (header_error(&error), Some(error)),
        Ok(mut reader) => match io::copy(&mut reader, released) {
            Ok(_) => (Outcome::Success, None),
            Err(error) if armor_failed.get() => (Outcome::ArmorFailure, Some(error.into())),
            Err(error) => {
                let error = error.downcast::<AgeError>().expect("typed STREAM error");
                assert!(matches!(
                    error,
                    AgeError::AuthenticationFailed
                        | AgeError::Truncated
                        | AgeError::InvalidFormat(_)
                ));
                (Outcome::PayloadFailure, Some(error))
            }
        },
    }
}

struct TrackArmor<'a, R> {
    input: AgeArmorReader<R>,
    failed: &'a Cell<bool>,
}

impl<R: Read> Read for TrackArmor<'_, R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.input
            .read(bytes)
            .inspect_err(|_| self.failed.set(true))
    }
}

fn streaming(vector: &Vector<'_>, released: &mut Released) -> (Outcome, Option<AgeError>) {
    let failed = Cell::new(false);
    let input = vector.bytes.as_slice();
    if vector.armored {
        let armor = TrackArmor {
            input: AgeArmorReader::new(input),
            failed: &failed,
        };
        stream_from(vector, armor, &failed, released)
    } else {
        stream_from(vector, input, &failed, released)
    }
}

fn buffered(vector: &Vector<'_>, released: &mut Released) -> (Outcome, Option<AgeError>) {
    let input = vector.bytes.as_slice();
    let armored = vector
        .armored
        .then(|| std::str::from_utf8(input).expect("armored fixture is UTF-8"));
    let result = if let Some(text) = armored {
        AgeFile::decrypt_armored(text, &vector.identities)
    } else {
        AgeFile::decrypt(input, &vector.identities)
    };
    let error = match result {
        Ok(plaintext) => {
            released.write_all(&plaintext).expect("hash plaintext");
            return (Outcome::Success, None);
        }
        Err(error) => error,
    };

    // Buffered decryption does not expose the failure stage. Probe armor and
    // the authenticated detached header to resolve classes shared across layers.
    let decoded;
    let binary = if let Some(text) = armored {
        match AgeArmor::decode(text) {
            Ok(bytes) => {
                decoded = bytes;
                decoded.as_slice()
            }
            Err(armor_error) => {
                assert_eq!(
                    format!("{error:?}"),
                    format!("{armor_error:?}"),
                    "strict armor must fail before binary parsing"
                );
                return (Outcome::ArmorFailure, Some(error));
            }
        }
    } else {
        input
    };
    let class = match &error {
        AgeError::AuthenticationFailed => Outcome::PayloadFailure,
        AgeError::InvalidFormat(_) | AgeError::LimitExceeded(_) | AgeError::Truncated
            if AgeFile::extract_header(binary).is_ok_and(|header| {
                binary.len() - header.len() >= 16
                    && AgeFile::decrypt_header(&header, &vector.identities).is_ok()
            }) =>
        {
            Outcome::PayloadFailure
        }
        _ => header_error(&error),
    };
    (class, Some(error))
}

fn run_corpus(stream: bool) {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/cctv");
    let mut entries: Vec<_> = fs::read_dir(directory)
        .expect("read vendored corpus")
        .map(|entry| entry.expect("vector directory entry").path())
        .filter(|path| {
            !matches!(
                path.file_name().and_then(|name| name.to_str()),
                Some("README.md" | ".gitattributes")
            )
        })
        .collect();
    entries.sort();
    assert_eq!(entries.len(), 147, "official vector count");
    let (mut armor, mut compressed) = (0, 0);
    let mut failures = Vec::new();
    for path in &entries {
        let name = path.file_name().expect("file name").to_string_lossy();
        let bytes = fs::read(path).expect("read vector");
        let vector = Vector::parse(&bytes);
        armor += usize::from(vector.armored);
        compressed += usize::from(vector.compressed);
        let mut released = Released::default();
        let (actual, error) = if stream {
            streaming(&vector, &mut released)
        } else {
            buffered(&vector, &mut released)
        };
        if matches!(name.as_ref(), "hybrid_identity" | "hybrid_low_order")
            && !matches!(
                error,
                Some(AgeError::InvalidFormat(_) | AgeError::InvalidHeader(_))
            )
        {
            failures.push(format!(
                "{name}: expected a hybrid recipient format error: {error:?}"
            ));
        }
        if actual != vector.expected {
            failures.push(format!(
                "{name}: expected {:?}, got {actual:?}: {error:?}",
                vector.expected
            ));
        }
        if stream || actual == Outcome::Success {
            if let Some(hash) = vector.hash {
                let mut actual_hash = String::with_capacity(64);
                for byte in released.digest.finalize() {
                    write!(actual_hash, "{byte:02x}").expect("hex formatting");
                }
                if actual_hash != hash {
                    failures.push(format!(
                        "{name}: hash mismatch ({} bytes): {error:?}",
                        released.bytes
                    ));
                }
            }
        } else if released.bytes != 0 {
            failures.push(format!("{name}: buffered failure released plaintext"));
        }
    }
    assert_eq!((armor, compressed), (37, 22));
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    println!("147/147 official CCTV vectors (37 armored, 22 zlib, 0 skipped)");
}

#[test]
fn cctv_streaming() {
    run_corpus(true);
}

#[test]
fn cctv_buffered() {
    run_corpus(false);
}
