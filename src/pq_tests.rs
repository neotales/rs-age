use super::*;

#[test]
fn hybrid_keys_and_file_keys_round_trip() {
    let key = AgeKey::generate_hybrid().expect("hybrid key");
    assert!(key.public_key.starts_with("age1pq1"));
    assert!(key.private_key.starts_with("AGE-SECRET-KEY-PQ-1"));

    let recipient = AgeRecipient::from_public_key(&key.public_key).expect("recipient");
    let identity = AgeIdentity::from_private_key(&key.private_key).expect("identity");
    assert!(matches!(recipient, AgeRecipient::Hybrid { .. }));
    assert!(matches!(identity, AgeIdentity::Hybrid { .. }));
    assert_eq!(
        recipient.to_public_key().expect("public key"),
        key.public_key
    );
    assert_eq!(
        identity.to_private_key().expect("private key"),
        key.private_key
    );
    assert_eq!(
        identity
            .recipient()
            .expect("recipient")
            .to_public_key()
            .expect("public key"),
        key.public_key
    );

    let file_key = [0x42u8; 16];
    let stanza = recipient.wrap(&file_key).expect("stanza");
    assert_eq!(stanza.r#type, "mlkem768x25519");
    assert_eq!(stanza.args.len(), 1);
    assert_eq!(stanza.body.len(), 32);
    let unwrapped = identity
        .file_key_from_stanzas(std::slice::from_ref(&stanza))
        .expect("unwrap result")
        .expect("matching identity");
    assert_eq!(unwrapped.as_slice(), file_key);

    let encrypted = AgeFile::encrypt(b"hybrid payload", &[recipient]).expect("encrypt");
    assert_eq!(
        AgeFile::decrypt(&encrypted, &[identity]).expect("decrypt"),
        b"hybrid payload"
    );
}

#[test]
fn hybrid_parse_helpers_dispatch_without_exposing_secrets() {
    let identity = generate_hybrid_identity().expect("identity");
    let encoded = identity.to_private_key().expect("private key");
    let recipient = identity.recipient().expect("recipient");
    let encoded_public = recipient.to_public_key().expect("public key");

    let parsed_identity = parse_identities(&encoded).expect("identities");
    let parsed_recipient = parse_recipients(&encoded_public).expect("recipients");
    assert!(matches!(
        parsed_identity.as_slice(),
        [AgeIdentity::Hybrid { .. }]
    ));
    assert!(matches!(
        parsed_recipient.as_slice(),
        [AgeRecipient::Hybrid { .. }]
    ));
    assert!(parse_identities(&encoded.to_ascii_lowercase()).is_err());
    assert!(parse_recipients(&encoded_public.to_ascii_uppercase()).is_err());
    assert!(!format!("{identity:?}").contains(&encoded));
    assert!(!format!("{recipient:?}").contains(&encoded_public));
}

#[test]
fn hybrid_identity_mismatch_is_not_a_format_error() {
    let identity = generate_hybrid_identity().expect("identity");
    let other = generate_hybrid_identity().expect("other identity");
    let stanza = identity
        .recipient()
        .expect("recipient")
        .wrap(&[7u8; 16])
        .expect("stanza");

    assert!(matches!(
        other.file_key_from_stanzas(std::slice::from_ref(&stanza)),
        Ok(None)
    ));

    let mut malformed_args = stanza.clone();
    malformed_args.args.push("extra".to_owned());
    assert!(identity.file_key_from_stanzas(&[malformed_args]).is_err());

    let mut malformed_body = stanza;
    malformed_body.body.pop();
    assert!(identity.file_key_from_stanzas(&[malformed_body]).is_err());
}

#[test]
fn hybrid_labels_separate_post_quantum_and_classic_recipients() {
    let hybrid = generate_hybrid_identity()
        .expect("hybrid identity")
        .recipient()
        .expect("hybrid recipient");
    #[allow(deprecated)]
    let classic = generate_x25519_identity()
        .expect("classic identity")
        .recipient()
        .expect("classic recipient");
    let hybrid_again = generate_hybrid_identity()
        .expect("second hybrid identity")
        .recipient()
        .expect("second hybrid recipient");

    assert!(hybrid.is_hybrid());
    assert!(hybrid.is_post_quantum());
    assert!(!classic.is_hybrid());
    assert!(!classic.is_post_quantum());
    assert!(hybrid.compatible_with(&hybrid_again));
    assert!(!hybrid.compatible_with(&classic));
    assert_eq!(hybrid.labels(), &[POSTQUANTUM_LABEL]);
    let no_labels: &[&str] = &[];
    assert_eq!(classic.labels(), no_labels);
    assert!(AgeFile::encrypt(b"mixed", &[hybrid, classic]).is_err());
    assert!(AgeFile::encrypt(b"hybrid", &[hybrid_again]).is_ok());
}

#[test]
fn scrypt_carries_post_quantum_label_and_parse_pq_rejects_classic() {
    let scrypt = AgeRecipient::from_passphrase_default("correct-horse-battery").expect("scrypt");
    assert!(scrypt.is_post_quantum());
    assert!(!scrypt.is_hybrid());
    assert_eq!(scrypt.labels(), &[POSTQUANTUM_LABEL]);

    let pq = AgeKey::generate().expect("default generate is pq");
    assert!(pq.public_key.starts_with("age1pq1"));
    assert!(pq.private_key.starts_with("AGE-SECRET-KEY-PQ-1"));
    #[allow(deprecated)]
    let classic = AgeKey::generate_x25519().expect("classic key");
    assert!(classic.public_key.starts_with("age1"));
    assert!(!classic.public_key.starts_with("age1pq1"));

    let parsed = parse_post_quantum_recipients(&pq.public_key).expect("pq recipient");
    assert_eq!(parsed.len(), 1);
    assert!(parse_post_quantum_recipients(&classic.public_key).is_err());
    assert!(AgeRecipient::from_post_quantum_public_key(&classic.public_key).is_err());
}

#[test]
fn header_inspection_and_recipient_cap_work() {
    let pq = AgeKey::generate().expect("pq key");
    let pq_recipient = AgeRecipient::from_public_key(&pq.public_key).expect("pq recipient");
    let pq_cipher = AgeFile::encrypt(b"pq", std::slice::from_ref(&pq_recipient)).expect("encrypt");
    let pq_armored =
        AgeFile::encrypt_armored(b"pq", std::slice::from_ref(&pq_recipient)).expect("armor");
    assert_eq!(
        AgeFile::inspect(&pq_cipher).expect("inspect binary"),
        HeaderInspection {
            stanza_types: vec!["mlkem768x25519".to_owned()],
            post_quantum: PostQuantumStatus::Yes,
        }
    );
    assert_eq!(
        AgeFile::inspect(pq_armored.as_bytes()).expect("inspect armored"),
        HeaderInspection {
            stanza_types: vec!["mlkem768x25519".to_owned()],
            post_quantum: PostQuantumStatus::Yes,
        }
    );

    #[allow(deprecated)]
    let classic = AgeKey::generate_x25519().expect("classic");
    let classic_recipient =
        AgeRecipient::from_public_key(&classic.public_key).expect("classic recipient");
    let classic_cipher = AgeFile::encrypt(b"classic", &[classic_recipient]).expect("encrypt");
    assert_eq!(
        AgeFile::inspect(&classic_cipher)
            .expect("inspect classic")
            .post_quantum,
        PostQuantumStatus::No
    );

    let scrypt = AgeRecipient::from_passphrase("passphrase", 12).expect("scrypt");
    let scrypt_cipher = AgeFile::encrypt(b"passphrase", &[scrypt]).expect("encrypt");
    assert_eq!(
        AgeFile::inspect(&scrypt_cipher).expect("inspect scrypt"),
        HeaderInspection {
            stanza_types: vec!["scrypt".to_owned()],
            post_quantum: PostQuantumStatus::Yes,
        }
    );

    let too_many = vec![pq_recipient; 1025];
    assert!(matches!(
        AgeFile::encrypt(b"too many", &too_many),
        Err(AgeError::LimitExceeded(_))
    ));
}
