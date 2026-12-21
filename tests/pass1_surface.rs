//! Public contracts for streaming, file replacement, and recipient policy.

use std::{
    fs,
    io::{self, Cursor, Read, Write},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use neotales_age::{
    AgeArmor, AgeArmorReader, AgeArmorWriter, AgeDecryptReader, AgeDecryptReaderAt,
    AgeEncryptReader, AgeEncryptWriter, AgeError, AgeFile, AgeIdentity, AgeReadOptions,
    AgeRecipient, Identity, PostQuantumStatus, ReaderAt, Recipient, Result, Stanza,
};

const CHUNK: usize = 64 * 1024;

#[test]
fn payload_key_decrypt_reader_supports_default_and_explicit_limits() {
    let key = [0x42; 32];
    let mut writer = AgeEncryptWriter::from_payload_key(Vec::new(), &key).expect("encryptor");
    writer.write_all(b"payload").expect("write plaintext");
    let ciphertext = writer.finish_and_get().expect("finish");

    let mut reader =
        AgeDecryptReader::from_payload_key(ciphertext.as_slice(), &key).expect("decryptor");
    let mut plaintext = Vec::new();
    reader.read_to_end(&mut plaintext).expect("verify payload");
    assert_eq!(plaintext, b"payload");

    let options = AgeReadOptions::new().with_max_payload_bytes(6);
    let mut limited =
        AgeDecryptReader::from_payload_key_with_options(ciphertext.as_slice(), &key, options)
            .expect("decryptor");
    let error = limited
        .read_to_end(&mut Vec::new())
        .expect_err("payload limit");
    assert!(matches!(AgeError::from(error), AgeError::LimitExceeded(_)));
}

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
#[cfg(feature = "ssh")]
fn ssh_recipient_serializes_without_a_comment() {
    use neotales_age::{SshEd25519Key, SshRsaKey};

    let rsa_line = include_str!("data/rsa-unbalanced.pub")
        .split_ascii_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let rsa_key = SshRsaKey::parse_public_key(format!("{rsa_line} comment")).expect("parse RSA");
    assert_eq!(rsa_key.to_public_key().expect("serialize RSA"), rsa_line);
    for line in [
        SshEd25519Key::export_public_key(&[0x44; 32]).expect("test public key"),
        rsa_line,
    ] {
        let recipient =
            AgeRecipient::from_ssh_public_key(format!("{line} test-comment")).expect("parse");
        assert_eq!(recipient.to_public_key().expect("serialize"), line);
    }
}

#[test]
#[cfg(feature = "ssh")]
fn ssh_rsa_recipient_import_enforces_modulus_bounds() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    for size in [1024, 16_385] {
        let mut modulus = vec![0xff; usize::div_ceil(size, 8)];
        modulus[0] >>= (modulus.len() * 8) - size;
        if modulus[0] & 0x80 != 0 {
            modulus.insert(0, 0); // Positive SSH mpint.
        }
        let mut wire = Vec::new();
        for field in [b"ssh-rsa".as_slice(), &[1, 0, 1], &modulus] {
            wire.extend(
                u32::try_from(field.len())
                    .expect("fixture field size")
                    .to_be_bytes(),
            );
            wire.extend_from_slice(field);
        }
        let line = format!("ssh-rsa {}", STANDARD.encode(wire));
        assert!(matches!(
            AgeRecipient::from_ssh_public_key(line),
            Err(AgeError::InvalidKey(
                "SSH RSA modulus must contain between 2048 and 16384 bits"
            ))
        ));
    }
}

#[cfg(not(feature = "ssh"))]
#[test]
fn ssh_keys_report_the_missing_feature() {
    use neotales_age::{parse_identities, parse_recipients};

    for input in ["ssh-ed25519 AAAA", "ssh-rsa AAAA", "restrict ssh-rsa AAAA"] {
        assert!(matches!(
            AgeRecipient::from_public_key(input),
            Err(AgeError::Unsupported(
                "SSH recipients require the `ssh` feature"
            ))
        ));
        assert!(matches!(
            parse_recipients(&format!("# comment\n{input}\n")),
            Err(AgeError::Unsupported(
                "SSH recipients require the `ssh` feature"
            ))
        ));
    }
    for input in [
        include_str!("data/rsa-unbalanced-openssh.pem"),
        include_str!("data/rsa-unbalanced-pkcs1.pem"),
        include_str!("data/rsa-unbalanced-pkcs8.pem"),
    ] {
        assert!(matches!(
            AgeIdentity::from_private_key(input),
            Err(AgeError::Unsupported(
                "SSH identities require the `ssh` feature"
            ))
        ));
        assert!(matches!(
            parse_identities(&format!("# comment\n{input}")),
            Err(AgeError::Unsupported(
                "SSH identities require the `ssh` feature"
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
        "ssh-ed25519",
        "ssh-rsa",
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

#[test]
fn armor_writer_composes_with_encrypt_writer_and_reader_fills_large_buffers() {
    let identity = AgeIdentity::generate_hybrid().expect("identity");
    let recipient = identity.recipient().expect("recipient");
    let plaintext = vec![0xab; CHUNK + 1234];

    let armor = AgeArmorWriter::new(Vec::new());
    let mut encryptor = AgeEncryptWriter::new(armor, &[recipient]).expect("encryptor");
    encryptor.write_all(&plaintext).expect("write plaintext");
    let mut armor = encryptor.finish_and_get().expect("finish encryptor");
    assert!(!armor.is_finished());
    armor.finish().expect("finish armor");
    assert!(armor.is_finished());
    let armored = armor.finish_and_get().expect("get armored bytes");

    let mut armor_reader = AgeArmorReader::new(armored.as_slice());
    let mut first_buf = vec![0u8; 4096];
    let first_read = armor_reader.read(&mut first_buf).expect("batched read");
    assert!(
        first_read > 48,
        "AgeArmorReader should fill multi-line buffers in one read (got {first_read})"
    );

    let mut decrypted = Vec::new();
    let mut decryptor = AgeDecryptReader::new(AgeArmorReader::new(armored.as_slice()), &[identity])
        .expect("decryptor");
    decryptor.read_to_end(&mut decrypted).expect("decrypt");
    assert_eq!(decrypted, plaintext);
}

#[test]
fn decrypt_file_with_options_and_inspect_file_work_for_binary_and_armored() {
    let identity = AgeIdentity::generate_hybrid().expect("identity");
    let recipient = identity.recipient().expect("recipient");
    let plaintext = vec![0x5c; 1024];

    let dir = Scratch::new();
    let bin_path = dir.0.join("inspect-bin.age");
    let armor_path = dir.0.join("inspect-armor.age");
    let out_path = dir.0.join("decrypt-opts.out");

    let ciphertext = AgeFile::encrypt(&plaintext, &[recipient]).expect("encrypt");
    fs::write(&bin_path, &ciphertext).expect("write binary");
    fs::write(&armor_path, AgeArmor::encode(&ciphertext)).expect("write armored");

    for path in [&bin_path, &armor_path] {
        let inspection = AgeFile::inspect_file(path).expect("inspect file");
        assert_eq!(inspection.post_quantum, PostQuantumStatus::Yes);
        assert_eq!(inspection.stanza_types, vec!["mlkem768x25519"]);
    }

    let strict = AgeReadOptions::new().with_max_payload_bytes(512);
    let err = AgeFile::decrypt_file_with_options(
        &bin_path,
        &out_path,
        std::slice::from_ref(&identity),
        strict,
    )
    .expect_err("limit exceeded");
    assert!(matches!(err, AgeError::LimitExceeded(_)));
    assert!(!out_path.exists());

    let allowed = AgeReadOptions::new().with_max_payload_bytes(1024);
    AgeFile::decrypt_file_with_options(&armor_path, &out_path, &[identity], allowed)
        .expect("decrypt armored with options");
    assert_eq!(fs::read(&out_path).expect("read decrypted"), plaintext);
}
