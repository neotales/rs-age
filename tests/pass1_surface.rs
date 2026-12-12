//! Public contracts for streaming, file replacement, and recipient policy.

use std::{
    fs,
    io::{self, Cursor, Read, Write},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use neotales_age::{
    AgeArmor, AgeArmorReader, AgeDecryptReader, AgeDecryptReaderAt, AgeEncryptReader,
    AgeEncryptWriter, AgeError, AgeFile, AgeIdentity, AgeReadOptions, AgeRecipient, Identity,
    PostQuantumStatus, ReaderAt, Recipient, Result, SshEd25519Key, Stanza,
};

const CHUNK: usize = 64 * 1024;

#[test]
fn empty_identities_are_rejected_without_reading_input() {
    struct Unreadable;
    impl Read for Unreadable {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("input must not be read without credentials")
        }
    }
    impl ReaderAt for Unreadable {
        fn read_at(&mut self, _: &mut [u8], _: u64) -> io::Result<usize> {
            panic!("random-access input must not be read without credentials")
        }
    }

    let mut output = Vec::new();
    let missing = |error| {
        assert!(matches!(
            error,
            AgeError::InvalidKey("at least one identity is required")
        ));
    };
    missing(AgeDecryptReader::new(Unreadable, &[]).expect_err("missing credentials"));
    missing(AgeDecryptReaderAt::new(Unreadable, CHUNK, &[]).expect_err("missing credentials"));
    missing(
        AgeFile::decrypt_reader(&mut Unreadable, &mut output, &[])
            .expect_err("missing credentials"),
    );
    missing(
        AgeFile::decrypt_reader_armored(&mut Unreadable, &mut output, &[])
            .expect_err("missing credentials"),
    );
    missing(AgeFile::decrypt(b"", &[]).expect_err("missing credentials"));
    missing(AgeFile::decrypt_armored("", &[]).expect_err("missing credentials"));
    missing(AgeFile::decrypt_header(b"", &[]).expect_err("missing credentials"));
    missing(AgeFile::decrypt_with_identities(b"", &[]).expect_err("missing credentials"));
    assert_eq!(output, [] as [u8; 0]);

    let invalid = AgeReadOptions::new().with_max_header_bytes(0);
    assert!(matches!(
        AgeDecryptReaderAt::new_with_options(Unreadable, CHUNK, &[], invalid),
        Err(AgeError::InvalidFormat("read limits are too small"))
    ));
    assert!(matches!(
        AgeDecryptReader::new_with_options(Unreadable, &[], invalid),
        Err(AgeError::InvalidFormat("read limits are too small"))
    ));
}

#[test]
fn one_shot_decryption_presizes_the_plaintext() {
    let identity = AgeIdentity::from_x25519_bytes([0x51; 32]);
    let recipient = identity.recipient().expect("recipient");
    let identities = std::slice::from_ref(&identity);
    for size in [0, CHUNK - 1, CHUNK, CHUNK + 1, 1024 * 1024] {
        let plaintext = vec![0x51; size];
        let ciphertext =
            AgeFile::encrypt(&plaintext, std::slice::from_ref(&recipient)).expect("encrypt");
        let options = AgeReadOptions::new().with_max_payload_bytes(size);
        let decrypted =
            AgeFile::decrypt_with_options(&ciphertext, identities, options).expect("decrypt");
        assert_eq!(decrypted, plaintext);
        assert_eq!(decrypted.capacity(), size, "plaintext size {size}");
        if size != 0 {
            assert!(matches!(
                AgeFile::decrypt_with_options(
                    &ciphertext,
                    identities,
                    options.with_max_payload_bytes(size - 1)
                ),
                Err(AgeError::LimitExceeded(_))
            ));
        }
    }
}

#[test]
fn binary_and_armored_streams_verify_eof() {
    let identity = AgeIdentity::generate_hybrid().expect("identity");
    let recipient = identity.recipient().expect("recipient");
    let recipients = std::slice::from_ref(&recipient);
    let identities = std::slice::from_ref(&identity);
    for size in [0, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK] {
        let plaintext = vec![0x51; size];
        let mut encrypted = Vec::new();
        AgeEncryptReader::new(plaintext.as_slice(), recipients)
            .expect("encrypt reader")
            .read_to_end(&mut encrypted)
            .expect("encrypt through EOF");
        let armored = AgeArmor::encode(&encrypted);
        let mut binary = AgeDecryptReader::new(encrypted.as_slice(), identities).expect("header");
        let mut armor = AgeDecryptReader::new(AgeArmorReader::new(armored.as_bytes()), identities)
            .expect("armored header");
        for reader in [&mut binary as &mut dyn Read, &mut armor] {
            let mut decrypted = Vec::new();
            reader
                .read_to_end(&mut decrypted)
                .expect("authenticated EOF");
            assert_eq!(decrypted, plaintext);
            assert_eq!(reader.read(&mut [0]).expect("stable EOF"), 0);
        }
    }
    let plaintext = vec![0x58; CHUNK];
    let mut ciphertext = AgeFile::encrypt(&plaintext, recipients).expect("encrypt");
    ciphertext.push(0x42);
    let mut reader = AgeDecryptReader::new(ciphertext.as_slice(), identities).expect("header");
    let mut released = Vec::new();
    let error = reader
        .read_to_end(&mut released)
        .expect_err("trailing data");
    assert_eq!(released, plaintext);
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(matches!(
        error.downcast::<AgeError>(),
        Ok(AgeError::InvalidFormat("trailing data after payload"))
    ));
    assert!(AgeFile::decrypt(&ciphertext, identities).is_err());
}

#[test]
fn random_access_reads_across_chunk_and_cache_boundaries() {
    let identity = AgeIdentity::generate_hybrid().expect("identity");
    let plaintext: Vec<_> = (0..2 * CHUNK + 13)
        .map(|i| u8::try_from(i % 251).expect("byte"))
        .collect();
    let ciphertext =
        AgeFile::encrypt(&plaintext, &[identity.recipient().expect("recipient")]).expect("encrypt");
    let mut reader =
        AgeDecryptReaderAt::new(Cursor::new(&ciphertext), ciphertext.len(), &[identity])
            .expect("authenticated length");
    assert_eq!(reader.plaintext_size(), plaintext.len() as u64);
    for offset in [CHUNK - 6, CHUNK - 3, 2 * CHUNK - 7, 2 * CHUNK - 2, 3] {
        let mut output = [0; 12];
        assert_eq!(
            reader.read_at(&mut output, offset).expect("range"),
            output.len()
        );
        assert_eq!(output, plaintext[offset..offset + output.len()]);
    }
}

#[test]
fn random_access_preserves_the_typed_chunk_failure_only_once() {
    let identity = AgeIdentity::from_x25519_bytes([0x51; 32]);
    let recipient = identity.recipient().expect("recipient");
    let mut ciphertext = AgeFile::encrypt(&vec![0x51; CHUNK + 1], &[recipient]).expect("encrypt");
    let header = AgeFile::extract_header(&ciphertext).expect("header");
    ciphertext[header.len() + 16] ^= 1;
    let mut reader = AgeDecryptReaderAt::from_slice(&ciphertext, &[identity]).expect("final chunk");
    let mut output = [0; 1];
    assert_eq!(
        reader.read_at(&mut output, CHUNK + 1).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    let first = reader.read_at(&mut output, 0).unwrap_err();
    assert!(matches!(
        first
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<AgeError>()),
        Some(AgeError::AuthenticationFailed)
    ));
    let repeated = reader.read_at(&mut output, CHUNK).unwrap_err();
    assert_eq!(repeated.kind(), first.kind());
    assert!(
        repeated
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<AgeError>())
            .is_none()
    );
}

#[test]
fn random_access_retries_transient_source_errors_without_latching() {
    struct Source {
        ciphertext: Cursor<Vec<u8>>,
        fail_once: Option<io::ErrorKind>,
        reads: usize,
    }
    impl ReaderAt for Source {
        fn read_at(&mut self, output: &mut [u8], offset: u64) -> io::Result<usize> {
            self.reads += 1;
            if let Some(kind) = self.fail_once.take() {
                return Err(kind.into());
            }
            self.ciphertext.read_at(output, offset)
        }
    }

    let identity = AgeIdentity::from_x25519_bytes([0x51; 32]);
    let mut plaintext = vec![0x51; CHUNK];
    plaintext.push(0x52);
    let ciphertext =
        AgeFile::encrypt(&plaintext, &[identity.recipient().expect("recipient")]).expect("encrypt");

    for kind in [
        io::ErrorKind::Interrupted,
        io::ErrorKind::WouldBlock,
        io::ErrorKind::TimedOut,
    ] {
        let source = Source {
            ciphertext: Cursor::new(ciphertext.clone()),
            fail_once: None,
            reads: 0,
        };
        let mut reader =
            AgeDecryptReaderAt::new(source, ciphertext.len(), std::slice::from_ref(&identity))
                .expect("final chunk");
        reader.source_mut().fail_once = Some(kind);

        let mut first = vec![0; CHUNK];
        let error = reader.read_at(&mut first, 0).unwrap_err();
        assert_eq!(error.kind(), kind);
        assert!(matches!(
            error.downcast::<AgeError>(),
            Ok(AgeError::Io(source_error)) if source_error.kind() == kind
        ));

        let reads = reader.source().reads;
        let mut final_byte = [0];
        assert_eq!(
            reader
                .read_at(&mut final_byte, CHUNK)
                .expect("cached chunk"),
            1
        );
        assert_eq!(final_byte, plaintext[CHUNK..]);
        assert_eq!(reader.source().reads, reads);

        assert_eq!(reader.read_at(&mut first, 0).expect("retry"), CHUNK);
        assert_eq!(first, plaintext[..CHUNK]);

        *reader.source_mut().ciphertext.get_mut().last_mut().unwrap() ^= 1;
        let terminal = reader.read_at(&mut final_byte, CHUNK).unwrap_err();
        assert_eq!(terminal.kind(), io::ErrorKind::InvalidData);
        assert!(matches!(
            terminal.downcast::<AgeError>(),
            Ok(AgeError::AuthenticationFailed)
        ));
        let reads = reader.source().reads;
        let repeated = reader.read_at(&mut first, 0).unwrap_err();
        assert_eq!(repeated.kind(), io::ErrorKind::InvalidData);
        assert!(repeated.downcast::<AgeError>().is_err());
        assert_eq!(reader.source().reads, reads);
    }
}

#[test]
fn writer_requires_finish_and_will_not_retry_a_failed_write() {
    #[derive(Default)]
    struct Sink {
        attempts: usize,
        fail: bool,
    }
    impl Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.attempts += 1;
            if self.fail {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let identity = AgeIdentity::generate_hybrid().expect("identity");
    let recipient = identity.recipient().expect("recipient");
    let recipients = std::slice::from_ref(&recipient);
    let mut output = Vec::new();
    {
        let mut writer = AgeEncryptWriter::new(&mut output, recipients).expect("writer");
        writer.write_all(b"incomplete").expect("buffer plaintext");
    }
    assert!(AgeFile::decrypt(&output, std::slice::from_ref(&identity)).is_err());

    let mut writer = AgeEncryptWriter::new(Vec::new(), recipients).expect("writer");
    writer.write_all(b"complete").expect("buffer plaintext");
    writer.finish().expect("finish");
    let length = writer.get_ref().len();
    writer.finish().expect("idempotent finish");
    assert_eq!(writer.get_ref().len(), length);
    assert!(writer.write_all(b"too late").is_err());
    assert_eq!(
        AgeFile::decrypt(&writer.into_inner(), &[identity]).expect("finished file"),
        b"complete"
    );

    let mut sink = Sink::default();
    let attempts;
    {
        let mut writer = AgeEncryptWriter::new(&mut sink, recipients).expect("writer");
        writer.get_mut().fail = true;
        assert!(
            matches!(writer.finish(), Err(AgeError::Io(error)) if error.kind() == io::ErrorKind::BrokenPipe)
        );
        attempts = writer.get_ref().attempts;
        assert!(writer.finish().is_err());
        assert!(writer.write_all(b"too late").is_err());
    }
    assert_eq!(sink.attempts, attempts);
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "decrypt-file-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&path).expect("create scratch directory");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn decrypt_file_replaces_only_after_successful_eof() {
    let identity = AgeIdentity::generate_hybrid().expect("identity");
    let identities = std::slice::from_ref(&identity);
    let plaintext = vec![0x53; 2 * CHUNK];
    let binary =
        AgeFile::encrypt(&plaintext, &[identity.recipient().expect("recipient")]).expect("encrypt");
    let scratch = Scratch::new();
    let input = scratch.0.join("input");
    let output = scratch.0.join("output");
    for (good, mut bad) in [
        (binary.clone(), binary.clone()),
        (
            AgeArmor::encode(&binary).into_bytes(),
            AgeArmor::encode(&binary).into_bytes(),
        ),
    ] {
        bad.extend_from_slice(b"junk");
        fs::write(&output, b"old contents").expect("existing file");
        fs::write(&input, &bad).expect("bad input");
        assert!(AgeFile::decrypt_file(&input, &output, identities).is_err());
        assert_eq!(fs::read(&output).expect("existing output"), b"old contents");
        assert_eq!(
            fs::read_dir(&scratch.0).expect("scratch entries").count(),
            2
        );
        fs::write(&input, &good).expect("good input");
        AgeFile::decrypt_file(&input, &output, identities).expect("replace file");
        assert_eq!(fs::read(&output).expect("new output"), plaintext);
    }
}

#[test]
fn concrete_and_dynamic_decryption_validate_options_before_input() {
    for options in [
        AgeReadOptions::new().with_max_header_bytes(0),
        AgeReadOptions::new().with_max_stanzas(0),
        AgeReadOptions::new().with_max_stanza_body_bytes(0),
    ] {
        assert!(matches!(
            AgeFile::decrypt_with_options(b"", &[], options),
            Err(AgeError::InvalidFormat(_))
        ));
        assert!(matches!(
            AgeFile::decrypt_with_identities_with_options(b"", &[], options),
            Err(AgeError::InvalidFormat(_))
        ));
        assert!(matches!(
            AgeDecryptReader::new_with_options(&[][..], &[], options),
            Err(AgeError::InvalidFormat(_))
        ));
    }
}

#[test]
fn scrypt_is_exclusive_in_concrete_and_dynamic_encryption() {
    let passphrase = AgeRecipient::from_passphrase("public test passphrase", 4).expect("recipient");
    let hybrid = AgeIdentity::generate_hybrid()
        .expect("hybrid")
        .recipient()
        .expect("recipient");
    let (_, first) = Recipient::wrap_with_labels(&passphrase, &[0x61; 16]).expect("wrap");
    let (_, second) = Recipient::wrap_with_labels(&passphrase, &[0x61; 16]).expect("wrap again");
    assert!(first.iter().any(|label| label == "postquantum"));
    assert_eq!(first.len(), 2);
    assert_ne!(first, second);
    for other in [hybrid, passphrase.clone()] {
        assert!(!passphrase.compatible_with(&other));
        assert!(!other.compatible_with(&passphrase));
        assert!(matches!(
            AgeFile::encrypt(b"x", &[passphrase.clone(), other.clone()]),
            Err(AgeError::MixedScrypt)
        ));
        assert!(matches!(
            AgeFile::encrypt_with_recipients(
                b"x",
                &[Box::new(other), Box::new(passphrase.clone())]
            ),
            Err(AgeError::MixedScrypt)
        ));
    }
    let identity = AgeIdentity::from_passphrase("public test passphrase").expect("identity");
    let concrete = AgeFile::encrypt(b"x", std::slice::from_ref(&passphrase)).expect("lone scrypt");
    let dynamic =
        AgeFile::encrypt_with_recipients(b"x", &[Box::new(passphrase)]).expect("dynamic scrypt");
    let dynamic_identities: Vec<Box<dyn Identity>> = vec![Box::new(identity.clone())];
    for ciphertext in [concrete, dynamic] {
        assert_eq!(
            AgeFile::decrypt(&ciphertext, std::slice::from_ref(&identity)).expect("concrete"),
            b"x"
        );
        assert_eq!(
            AgeFile::decrypt_with_identities(&ciphertext, &dynamic_identities).expect("dynamic"),
            b"x"
        );
    }
}

#[test]
#[allow(deprecated)] // Exercise legacy SSH recipient interoperability.
fn ssh_recipient_serializes_without_a_comment() {
    for line in [
        SshEd25519Key::export_public_key(&[0x44; 32]).expect("test public key"),
        include_str!("data/rsa-unbalanced.pub")
            .split_ascii_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" "),
    ] {
        let recipient =
            AgeRecipient::from_ssh_public_key(format!("{line} test-comment")).expect("parse");
        assert_eq!(recipient.to_public_key().expect("serialize"), line);
    }
}

#[test]
fn manually_constructed_ssh_rsa_recipients_still_enforce_modulus_bounds() {
    use rsa::{BoxedUint, PublicKey};

    for size in [1024, 16_385] {
        let mut bytes = vec![0xff; usize::div_ceil(size, 8)];
        bytes[0] >>= (bytes.len() * 8) - size;
        let modulus = BoxedUint::from_be_slice(&bytes, u32::try_from(size).expect("fixture size"))
            .expect("fixture modulus");
        let public_key =
            PublicKey::new_with_size_limits(modulus, BoxedUint::from(65_537u32), size..=size)
                .expect("synthetic public key");
        let recipient = AgeRecipient::SshRsa {
            public_key,
            wire_key: Vec::new(),
        };
        assert!(matches!(
            recipient.wrap(&[0; 16]),
            Err(AgeError::InvalidKey(
                "SSH RSA modulus must contain between 2048 and 16384 bits"
            ))
        ));
    }
}

#[test]
fn armor_rejects_oversized_lines_and_trailers_without_draining_source() {
    for prefix in [
        format!("{}\n", AgeArmor::BEGIN),
        format!("{}\n{}\n", AgeArmor::BEGIN, AgeArmor::END),
    ] {
        let bytes = format!("{prefix}{}", " ".repeat(10_000));
        let mut source = Cursor::new(bytes.as_bytes());
        let mut armor = AgeArmorReader::new(&mut source);
        let error = armor.read(&mut [0; 48]).expect_err("oversized input");
        assert!(matches!(
            error.get_ref().and_then(|e| e.downcast_ref::<AgeError>()),
            Some(AgeError::InvalidFormat(_) | AgeError::LimitExceeded(_))
        ));
        assert!(
            armor.read(&mut [0]).is_err(),
            "armor failure must not become EOF"
        );
        assert!(source.position() <= 4096);
    }
}

#[test]
fn unauthenticated_header_classifies_known_stanza_names_with_precedence() {
    struct Names(Vec<&'static str>);
    impl Recipient for Names {
        fn wrap(&self, _: &[u8]) -> Result<Vec<Stanza>> {
            Ok(self
                .0
                .iter()
                .map(|name| Stanza::new(*name, [] as [&str; 0], Vec::new()))
                .collect())
        }
    }
    let status = |names: &[&'static str]| {
        let ciphertext = AgeFile::encrypt_with_recipients(b"", &[Box::new(Names(names.to_vec()))])
            .expect("build header");
        AgeFile::inspect(&ciphertext).expect("inspect").post_quantum
    };
    for name in [
        "piv-p256",
        "tpm-ecc",
        "tlock",
        "ledger-k256",
        "gpg-v1",
        "resign-pkesk-v1",
    ] {
        assert_eq!(
            status(&[name, "fido", "unrecognized"]),
            PostQuantumStatus::No
        );
    }
    assert_eq!(
        status(&[
            "age-encryption.org/fido2prf",
            "fido",
            "sntrup761x25519",
            "test-grease"
        ]),
        PostQuantumStatus::Yes
    );
    assert_eq!(
        status(&["fido", "unrecognized"]),
        PostQuantumStatus::Unknown
    );
    assert_eq!(status(&["test-grease"]), PostQuantumStatus::Unknown);
}
