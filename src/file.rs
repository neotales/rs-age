//! Binary and armored age v1 file encryption/decryption.

use std::{
    borrow::Cow,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, Write},
    path::Path,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    AgeArmor, AgeArmorReader, AgeDecryptReader, AgeEncryptReader, AgeIdentity, AgeReadOptions,
    AgeRecipient,
    codec::{
        ARMOR_PROBE_BYTES, STREAM_CHUNK_SIZE, STREAM_NONCE_SIZE, STREAM_TAG_LENGTH,
        maximum_armored_characters, starts_with_begin_marker,
    },
    crypto::{hkdf_sha256, random_array},
    error::{AgeError, Result},
    header::{build_header, parse_header},
    streaming::{age_error_into_io, require_identities, unwrap_file_key, unwrap_with_identities},
};

const PAYLOAD_NONCE_LENGTH: usize = STREAM_NONCE_SIZE;
const ARMOR_BINARY_LINE_LENGTH: usize = 48;

/// Unauthenticated syntactic classification of recipient stanza names.
///
/// A known classical name takes precedence (`No`). Otherwise an unknown name
/// or a header with only grease yields `Unknown`. `Yes` requires at least one
/// known post-quantum name and no other non-grease names outside that class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PostQuantumStatus {
    /// Every non-grease recipient stanza uses a known post-quantum construction.
    Yes,
    /// At least one recipient stanza uses a known classical-only construction.
    No,
    /// No classical names, but at least one unknown name or only grease.
    Unknown,
}

/// Unauthenticated metadata parsed from an age header, not a security guarantee.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct HeaderInspection {
    /// Recipient stanza types in header order, including grease.
    pub stanza_types: Vec<String>,
    /// Syntactic classification; the header and stanza bodies are not authenticated.
    pub post_quantum: PostQuantumStatus,
}

/// Encryption and decryption entry points for age files.
///
/// A unit struct holding no state, so its [`Debug`](std::fmt::Debug) output is
/// the type name and nothing else. A caller debugging a failed `encrypt` or
/// `decrypt` holds the returned `Vec<u8>` or [`AgeError`], not one of these.
#[derive(Debug)]
pub struct AgeFile;

impl AgeFile {
    /// Encrypts bytes to one or more recipients.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] when no recipient is supplied, a passphrase
    /// recipient is mixed with another recipient, entropy is unavailable, or
    /// a recipient wrapping operation fails.
    pub fn encrypt(plaintext: &[u8], recipients: &[AgeRecipient]) -> Result<Vec<u8>> {
        validate_recipients(recipients)?;
        let file_key = Zeroizing::new(random_array::<16>()?);
        let stanzas = recipients
            .iter()
            .map(|recipient| recipient.wrap(&file_key[..]))
            .collect::<Result<Vec<_>>>()?;
        let header = build_header(&stanzas, &file_key[..])?;
        let mut output = Vec::new();
        output.write_all(&header).map_err(AgeError::from)?;
        encrypt_payload(&mut io::Cursor::new(plaintext), &mut output, &file_key[..])?;
        Ok(output)
    }

    /// Encrypts bytes using dynamic recipient implementations.
    ///
    /// This is the extension-point equivalent of [`Self::encrypt`] and is
    /// useful for plugin recipients and other protocol adapters.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] when no recipients are supplied, labels are
    /// incompatible, entropy is unavailable, or a recipient fails.
    pub fn encrypt_with_recipients(
        plaintext: &[u8],
        recipients: &[Box<dyn crate::Recipient>],
    ) -> Result<Vec<u8>> {
        if recipients.is_empty() {
            return Err(AgeError::InvalidKey("at least one recipient is required"));
        }
        let file_key = Zeroizing::new(random_array::<16>()?);
        let mut stanzas = Vec::new();
        let mut expected_labels: Option<Vec<String>> = None;
        let mut labels_match = true;
        for recipient in recipients {
            let (mut wrapped, mut labels) = recipient.wrap_with_labels(&file_key[..])?;
            labels.sort();
            labels_match &= expected_labels
                .as_ref()
                .is_none_or(|expected| expected == &labels);
            expected_labels.get_or_insert(labels);
            if recipients.len() != 1 && wrapped.iter().any(is_scrypt_stanza) {
                return Err(AgeError::MixedScrypt);
            }
            stanzas.append(&mut wrapped);
            if stanzas.len() > 1024 {
                return Err(AgeError::LimitExceeded("too many recipient stanzas"));
            }
        }
        reject_mixed_scrypt(&stanzas)?;
        if !labels_match {
            return Err(AgeError::InvalidKey("incompatible age recipient labels"));
        }
        let header = build_header(&stanzas, &file_key[..])?;
        let mut output = Vec::new();
        output.write_all(&header).map_err(AgeError::from)?;
        encrypt_payload(&mut io::Cursor::new(plaintext), &mut output, &file_key[..])?;
        Ok(output)
    }

    /// Encrypts a file into a binary age file.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for path/I/O failures, invalid recipients, or
    /// recipient wrapping failures.
    pub fn encrypt_file(
        input_path: impl AsRef<Path>,
        output_path: impl AsRef<Path>,
        recipients: &[AgeRecipient],
    ) -> Result<()> {
        validate_recipients(recipients)?;
        let input_path = input_path.as_ref();
        let output_path = output_path.as_ref();
        ensure_distinct_paths(input_path, output_path)?;
        let mut input = File::open(input_path).map_err(AgeError::from)?;
        let (temporary_path, mut output) = create_temporary_output(output_path)?;
        let result = Self::encrypt_reader(&mut input, &mut output, recipients).and_then(|()| {
            output.sync_all().map_err(AgeError::from)?;
            std::fs::rename(&temporary_path, output_path).map_err(AgeError::from)
        });
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary_path);
        }
        result
    }

    /// Incrementally decrypts a binary or armored age file into a temporary
    /// file, replacing the destination only after successful EOF and sync.
    ///
    /// Unlike the buffered byte-slice APIs, memory does not grow with the
    /// payload. On failure an existing destination is left unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for path/I/O failures, malformed input, no
    /// matching identity, or authentication failure.
    pub fn decrypt_file(
        input_path: impl AsRef<Path>,
        output_path: impl AsRef<Path>,
        identities: &[AgeIdentity],
    ) -> Result<()> {
        require_identities(identities)?;
        let input_path = input_path.as_ref();
        let output_path = output_path.as_ref();
        ensure_distinct_paths(input_path, output_path)?;
        let mut input = File::open(input_path).map_err(AgeError::from)?;
        let mut probe = Vec::new();
        (&mut input)
            .take(ARMOR_PROBE_BYTES as u64)
            .read_to_end(&mut probe)?;
        input.rewind()?;
        let (temporary_path, mut output) = create_temporary_output(output_path)?;
        let decrypted = if starts_with_begin_marker(&probe) {
            AgeDecryptReader::new(AgeArmorReader::new(input), identities)
                .and_then(|mut reader| io::copy(&mut reader, &mut output).map_err(AgeError::from))
        } else {
            AgeDecryptReader::new(input, identities)
                .and_then(|mut reader| io::copy(&mut reader, &mut output).map_err(AgeError::from))
        };
        let synced = decrypted.and_then(|_| output.sync_all().map_err(AgeError::from));
        drop(output);
        let result = synced
            .and_then(|()| std::fs::rename(&temporary_path, output_path).map_err(AgeError::from));
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary_path);
        }
        result
    }

    /// Extracts and validates the complete binary age header.
    ///
    /// The returned bytes can be passed to [`Self::decrypt_header`] without
    /// retaining the encrypted payload.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for malformed headers or configured limit
    /// violations.
    pub fn extract_header(ciphertext: &[u8]) -> Result<Vec<u8>> {
        let (_header, payload_offset) = parse_header(ciphertext, AgeReadOptions::default())?;
        ciphertext
            .get(..payload_offset)
            .map(<[u8]>::to_vec)
            .ok_or(AgeError::InvalidHeader("header offset is out of range"))
    }

    /// Decrypts a detached age header and returns its authenticated file key.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for malformed headers, no matching identity, or an
    /// invalid header MAC.
    pub fn decrypt_header(
        header: &[u8],
        identities: &[AgeIdentity],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        require_identities(identities)?;
        let (parsed, _) = parse_header(header, AgeReadOptions::default())?;
        unwrap_file_key(&parsed, identities)
    }

    /// Encrypts bytes and returns the strict ASCII-armored representation.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`AgeFile::encrypt`].
    pub fn encrypt_armored(plaintext: &[u8], recipients: &[AgeRecipient]) -> Result<String> {
        Ok(AgeArmor::encode(&Self::encrypt(plaintext, recipients)?))
    }

    /// Inspects an age file header (binary or armored) without decrypting the payload.
    ///
    /// This is an unauthenticated syntactic classification of stanza names,
    /// not a cryptographic guarantee. See [`PostQuantumStatus`] for precedence.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] when the armor or header is malformed.
    pub fn inspect(ciphertext: &[u8]) -> Result<HeaderInspection> {
        Self::inspect_with_options(ciphertext, AgeReadOptions::default())
    }

    /// Inspects an age file header using explicit read limits.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] when limits are invalid or the armor/header is malformed.
    pub fn inspect_with_options(
        ciphertext: &[u8],
        options: AgeReadOptions,
    ) -> Result<HeaderInspection> {
        let options = options.validate()?;
        let binary = if starts_with_begin_marker(ciphertext) {
            let armored = std::str::from_utf8(ciphertext)
                .map_err(|_| AgeError::InvalidFormat("armor is not UTF-8"))?;
            Cow::Owned(AgeArmor::decode_with_options(armored, options)?)
        } else {
            Cow::Borrowed(ciphertext)
        };
        let (parsed, _) = parse_header(binary.as_ref(), options)?;
        reject_mixed_scrypt(&parsed.stanzas)?;
        let stanza_types: Vec<String> = parsed
            .stanzas
            .iter()
            .map(|stanza| stanza.r#type.clone())
            .collect();
        let mut saw_pq = false;
        let mut saw_classic = false;
        let mut saw_unknown = false;
        for kind in &stanza_types {
            match kind.as_str() {
                "mlkem768x25519"
                | "mlkem768p256tag"
                | "mlkem768p256tagv2"
                | "scrypt"
                | "age-encryption.org/fido2prf"
                | "fido"
                | "sntrup761x25519" => {
                    saw_pq = true;
                }
                "X25519" | "ssh-ed25519" | "ssh-rsa" | "p256tag" | "p256tagv2" | "piv-p256"
                | "tpm-ecc" | "tlock" | "ledger-k256" | "gpg-v1" | "resign-pkesk-v1" => {
                    saw_classic = true;
                }
                other if other.ends_with("-grease") => {}
                _ => saw_unknown = true,
            }
        }
        let post_quantum = if saw_classic {
            PostQuantumStatus::No
        } else if saw_unknown || !saw_pq {
            PostQuantumStatus::Unknown
        } else {
            PostQuantumStatus::Yes
        };
        Ok(HeaderInspection {
            stanza_types,
            post_quantum,
        })
    }

    /// Decrypts binary or automatically detected ASCII-armored bytes.
    ///
    /// Buffers the complete plaintext; no plaintext is returned on error.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for malformed input, no matching identity, an
    /// invalid header MAC, or payload authentication failure.
    pub fn decrypt(ciphertext: &[u8], identities: &[AgeIdentity]) -> Result<Vec<u8>> {
        Self::decrypt_with_options(ciphertext, identities, AgeReadOptions::default())
    }

    /// Decrypts with explicit resource limits.
    ///
    /// The default policy leaves payload and per-stanza body sizes unbounded;
    /// set [`AgeReadOptions::max_payload_bytes`] and
    /// [`AgeReadOptions::max_stanza_body_bytes`] when a resource cap is needed.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for malformed input, no matching identity, an
    /// invalid header MAC, payload authentication failure, or a limit
    /// violation.
    pub fn decrypt_with_options(
        ciphertext: &[u8],
        identities: &[AgeIdentity],
        options: AgeReadOptions,
    ) -> Result<Vec<u8>> {
        let options = options.validate()?;
        require_identities(identities)?;
        let binary = if starts_with_begin_marker(ciphertext) {
            let armored = std::str::from_utf8(ciphertext)
                .map_err(|_| AgeError::InvalidFormat("armor is not UTF-8"))?;
            Cow::Owned(AgeArmor::decode_with_options(armored, options)?)
        } else {
            Cow::Borrowed(ciphertext)
        };
        decrypt_binary(binary.as_ref(), identities, options)
    }

    /// Decrypts binary age bytes using dynamic identity implementations.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for malformed input, no matching identity, an
    /// invalid header MAC, or payload authentication failure.
    pub fn decrypt_with_identities(
        ciphertext: &[u8],
        identities: &[Box<dyn crate::Identity>],
    ) -> Result<Vec<u8>> {
        Self::decrypt_with_identities_with_options(
            ciphertext,
            identities,
            AgeReadOptions::default(),
        )
    }

    /// Decrypts binary age bytes using dynamic identities and explicit limits.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for malformed input, no matching identity, an
    /// invalid header MAC, payload authentication failure, or a limit
    /// violation.
    pub fn decrypt_with_identities_with_options(
        ciphertext: &[u8],
        identities: &[Box<dyn crate::Identity>],
        options: AgeReadOptions,
    ) -> Result<Vec<u8>> {
        let options = options.validate()?;
        require_identities(identities)?;
        let (header, payload_offset) = parse_header(ciphertext, options)?;
        let file_key = unwrap_with_identities(&header, identities.iter().map(Box::as_ref))?;
        decrypt_buffered_payload(&ciphertext[payload_offset..], &file_key, options)
    }

    /// Decrypts a strict ASCII-armored string.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for malformed armor, no matching identity, an
    /// invalid header MAC, or payload authentication failure.
    pub fn decrypt_armored(armored: &str, identities: &[AgeIdentity]) -> Result<Vec<u8>> {
        Self::decrypt_armored_with_options(armored, identities, AgeReadOptions::default())
    }

    /// Decrypts strict ASCII armor with explicit resource limits.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for malformed armor, no matching identity, an
    /// invalid header MAC, authentication failure, or a limit violation.
    pub fn decrypt_armored_with_options(
        armored: &str,
        identities: &[AgeIdentity],
        options: AgeReadOptions,
    ) -> Result<Vec<u8>> {
        let options = options.validate()?;
        require_identities(identities)?;
        let binary = AgeArmor::decode_with_options(armored, options)?;
        decrypt_binary(&binary, identities, options)
    }

    /// Encrypts a reader into a binary writer without buffering plaintext.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for invalid recipients, entropy failures, or
    /// reader/writer errors.
    pub fn encrypt_reader<R: Read, W: Write>(
        input: &mut R,
        output: &mut W,
        recipients: &[AgeRecipient],
    ) -> Result<()> {
        validate_recipients(recipients)?;
        let file_key = Zeroizing::new(random_array::<16>()?);
        let stanzas = recipients
            .iter()
            .map(|recipient| recipient.wrap(&file_key[..]))
            .collect::<Result<Vec<_>>>()?;
        let header = build_header(&stanzas, &file_key[..])?;
        output.write_all(&header).map_err(AgeError::from)?;
        encrypt_payload(input, output, &file_key[..])
    }

    /// Encrypts a reader into a strict ASCII-armored writer.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for invalid recipients, entropy failures, or
    /// reader/writer errors.
    pub fn encrypt_reader_armored<R: Read, W: Write>(
        input: &mut R,
        output: &mut W,
        recipients: &[AgeRecipient],
    ) -> Result<()> {
        validate_recipients(recipients)?;
        let file_key = Zeroizing::new(random_array::<16>()?);
        let stanzas = recipients
            .iter()
            .map(|recipient| recipient.wrap(&file_key[..]))
            .collect::<Result<Vec<_>>>()?;
        let header = build_header(&stanzas, &file_key[..])?;
        let mut armor = ArmorWriter::new(output);
        armor.write_all(&header).map_err(AgeError::from)?;
        encrypt_payload(input, &mut armor, &file_key[..])?;
        armor.finish()
    }

    /// Decrypts binary or automatically detected armor into a writer.
    ///
    /// Buffers the input and plaintext before writing anything. Use
    /// [`AgeDecryptReader`] for incremental decryption.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for I/O errors, malformed input, no matching
    /// identity, or authentication failure.
    pub fn decrypt_reader<R: Read, W: Write>(
        input: &mut R,
        output: &mut W,
        identities: &[AgeIdentity],
    ) -> Result<()> {
        Self::decrypt_reader_with_options(input, output, identities, AgeReadOptions::default())
    }

    /// Decrypts a bounded reader with explicit resource limits.
    ///
    /// Buffers input and plaintext before writing anything.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for I/O errors, malformed input, no matching
    /// identity, authentication failure, or a limit violation.
    pub fn decrypt_reader_with_options<R: Read, W: Write>(
        input: &mut R,
        output: &mut W,
        identities: &[AgeIdentity],
        options: AgeReadOptions,
    ) -> Result<()> {
        let options = options.validate()?;
        require_identities(identities)?;
        let maximum = maximum_armored_characters(options);
        let bytes = read_bounded(input, maximum)?;
        let plaintext = Self::decrypt_with_options(&bytes, identities, options)?;
        output.write_all(&plaintext).map_err(AgeError::from)
    }

    /// Decrypts a bounded armored reader into a writer.
    ///
    /// Buffers input and plaintext before writing anything. For incremental
    /// decryption, compose [`AgeArmorReader`] and [`AgeDecryptReader`].
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for I/O errors, malformed armor, no matching
    /// identity, or authentication failure.
    pub fn decrypt_reader_armored<R: Read, W: Write>(
        input: &mut R,
        output: &mut W,
        identities: &[AgeIdentity],
    ) -> Result<()> {
        Self::decrypt_reader_armored_with_options(
            input,
            output,
            identities,
            AgeReadOptions::default(),
        )
    }

    /// Decrypts a bounded armored reader with explicit resource limits.
    ///
    /// Buffers input and plaintext before writing anything.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for I/O errors, malformed armor, no matching
    /// identity, authentication failure, or a limit violation.
    pub fn decrypt_reader_armored_with_options<R: Read, W: Write>(
        input: &mut R,
        output: &mut W,
        identities: &[AgeIdentity],
        options: AgeReadOptions,
    ) -> Result<()> {
        let options = options.validate()?;
        require_identities(identities)?;
        let maximum = maximum_armored_characters(options);
        let bytes = read_bounded(input, maximum)?;
        let armored = std::str::from_utf8(&bytes)
            .map_err(|_| AgeError::InvalidFormat("armor is not UTF-8"))?;
        let plaintext = Self::decrypt_armored_with_options(armored, identities, options)?;
        output.write_all(&plaintext).map_err(AgeError::from)
    }
}

/// Encrypts bytes with the supplied recipients.
///
/// # Errors
///
/// Returns [`AgeError`] when recipient validation, entropy, or recipient
/// wrapping fails.
pub fn encrypt(plaintext: &[u8], recipients: &[AgeRecipient]) -> Result<Vec<u8>> {
    AgeFile::encrypt(plaintext, recipients)
}

/// Decrypts bytes with the supplied identities.
///
/// # Errors
///
/// Returns [`AgeError`] for malformed input, no matching identity, or
/// authentication failure.
pub fn decrypt(ciphertext: &[u8], identities: &[AgeIdentity]) -> Result<Vec<u8>> {
    AgeFile::decrypt(ciphertext, identities)
}

/// Encrypts bytes to strict ASCII armor.
///
/// # Errors
///
/// Returns the same errors as [`encrypt`].
pub fn encrypt_armored(plaintext: &[u8], recipients: &[AgeRecipient]) -> Result<String> {
    AgeFile::encrypt_armored(plaintext, recipients)
}

/// Decrypts strict ASCII armor.
///
/// # Errors
///
/// Returns the same errors as [`decrypt`].
pub fn decrypt_armored(armored: &str, identities: &[AgeIdentity]) -> Result<Vec<u8>> {
    AgeFile::decrypt_armored(armored, identities)
}

/// Decrypts strict ASCII armor with explicit resource limits.
///
/// # Errors
///
/// Returns the same errors as [`AgeFile::decrypt_with_options`].
pub fn decrypt_armored_with_options(
    armored: &str,
    identities: &[AgeIdentity],
    options: AgeReadOptions,
) -> Result<Vec<u8>> {
    AgeFile::decrypt_armored_with_options(armored, identities, options)
}

fn ensure_distinct_paths(input_path: &Path, output_path: &Path) -> Result<()> {
    let input_canonical = input_path.canonicalize().map_err(AgeError::Io)?;
    if output_path.exists()
        && output_path
            .canonicalize()
            .map_err(AgeError::from)
            .is_ok_and(|output_canonical| output_canonical == input_canonical)
    {
        return Err(AgeError::InvalidKey(
            "age input and output must be different files",
        ));
    }
    Ok(())
}

fn create_temporary_output(output_path: &Path) -> Result<(std::path::PathBuf, File)> {
    let parent = output_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = output_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("age-output");
    for _ in 0..16 {
        let suffix = u64::from_be_bytes(random_array::<8>()?);
        let temporary_path = parent.join(format!(".{file_name}.neotales-age-{suffix:016x}"));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        // A decrypting temporary file can already contain plaintext before EOF.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        match options.open(&temporary_path) {
            Ok(output) => return Ok((temporary_path, output)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(AgeError::Io(error)),
        }
    }
    Err(AgeError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a temporary age output",
    )))
}

pub(crate) fn validate_recipients(recipients: &[AgeRecipient]) -> Result<()> {
    if recipients.is_empty() {
        return Err(AgeError::InvalidKey("at least one recipient is required"));
    }
    if recipients.len() > 1024 {
        return Err(AgeError::LimitExceeded("too many recipient stanzas"));
    }
    AgeRecipient::validate_labels(recipients)
}

fn decrypt_binary(
    binary: &[u8],
    identities: &[AgeIdentity],
    options: AgeReadOptions,
) -> Result<Vec<u8>> {
    let (header, payload_offset) = parse_header(binary, options)?;
    let file_key = unwrap_file_key(&header, identities)?;
    decrypt_buffered_payload(&binary[payload_offset..], &file_key, options)
}

fn decrypt_buffered_payload(
    payload: &[u8],
    file_key: &[u8],
    options: AgeReadOptions,
) -> Result<Vec<u8>> {
    let mut reader = AgeDecryptReader::from_file_key(payload, file_key, options)?;
    let encrypted = payload.len() - PAYLOAD_NONCE_LENGTH;
    let chunk_size = STREAM_CHUNK_SIZE + STREAM_TAG_LENGTH;
    // Account for at most one tag in the short tail, even when it is malformed.
    let tag_bytes = (encrypted / chunk_size) * STREAM_TAG_LENGTH
        + (encrypted % chunk_size).min(STREAM_TAG_LENGTH);
    let expected_plaintext = (encrypted - tag_bytes).min(options.max_payload_bytes);
    let mut plaintext = Zeroizing::new(Vec::with_capacity(expected_plaintext));
    // Copy through EOF without asking the full Vec to grow for an EOF probe.
    io::copy(&mut reader, &mut *plaintext)?;
    Ok(std::mem::take(&mut *plaintext))
}

fn is_scrypt_stanza(stanza: &crate::Stanza) -> bool {
    stanza.r#type == "scrypt"
}

pub(crate) fn reject_mixed_scrypt(stanzas: &[crate::Stanza]) -> Result<()> {
    if stanzas.len() != 1 && stanzas.iter().any(is_scrypt_stanza) {
        return Err(AgeError::MixedScrypt);
    }
    Ok(())
}

fn encrypt_payload<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    file_key: &[u8],
) -> Result<()> {
    let nonce = Zeroizing::new(random_array::<PAYLOAD_NONCE_LENGTH>()?);
    output.write_all(&nonce[..]).map_err(AgeError::from)?;
    let payload_key = Zeroizing::new(hkdf_sha256(file_key, &nonce[..], b"payload")?);
    let mut reader = AgeEncryptReader::from_payload_key(input, &payload_key[..])?;
    io::copy(&mut reader, output)?;
    Ok(())
}

fn read_bounded(input: &mut impl Read, maximum: usize) -> Result<Vec<u8>> {
    let maximum_u64 = u64::try_from(maximum).unwrap_or(u64::MAX);
    let mut limited = input.take(maximum_u64.saturating_add(1));
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes).map_err(AgeError::from)?;
    if bytes.len() > maximum {
        return Err(AgeError::LimitExceeded("input is too large"));
    }
    Ok(bytes)
}

struct ArmorWriter<'a, W: Write> {
    inner: &'a mut W,
    pending: [u8; ARMOR_BINARY_LINE_LENGTH],
    pending_length: usize,
    started: bool,
    completed: bool,
}

impl<'a, W: Write> ArmorWriter<'a, W> {
    fn new(inner: &'a mut W) -> Self {
        Self {
            inner,
            pending: [0u8; ARMOR_BINARY_LINE_LENGTH],
            pending_length: 0,
            started: false,
            completed: false,
        }
    }

    fn finish(&mut self) -> Result<()> {
        if self.completed {
            return Ok(());
        }
        if !self.started {
            self.inner
                .write_all(format!("{}\n", AgeArmor::BEGIN).as_bytes())
                .map_err(AgeError::from)?;
            self.started = true;
        }
        self.flush_pending()?;
        self.inner
            .write_all(format!("{}\n", AgeArmor::END).as_bytes())
            .map_err(AgeError::from)?;
        self.completed = true;
        Ok(())
    }

    fn flush_pending(&mut self) -> Result<()> {
        if self.pending_length == 0 {
            return Ok(());
        }
        let pending = self
            .pending
            .get(..self.pending_length)
            .ok_or(AgeError::Crypto("armor line is out of range"))?;
        let line = STANDARD.encode(pending);
        self.inner
            .write_all(line.as_bytes())
            .map_err(AgeError::from)?;
        self.inner.write_all(b"\n").map_err(AgeError::from)?;
        if let Some(pending) = self.pending.get_mut(..self.pending_length) {
            pending.zeroize();
        }
        self.pending_length = 0;
        Ok(())
    }
}

impl<W: Write> Write for ArmorWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.completed {
            return Err(io::Error::other("armor writer is closed"));
        }
        if !self.started {
            self.inner
                .write_all(format!("{}\n", AgeArmor::BEGIN).as_bytes())?;
            self.started = true;
        }
        let mut offset = 0usize;
        while offset < bytes.len() {
            let available = ARMOR_BINARY_LINE_LENGTH
                .checked_sub(self.pending_length)
                .ok_or_else(|| io::Error::other("armor line length overflow"))?;
            let copied = available.min(bytes.len() - offset);
            let destination_start = self.pending_length;
            let destination_end = destination_start
                .checked_add(copied)
                .ok_or_else(|| io::Error::other("armor line length overflow"))?;
            let destination = self
                .pending
                .get_mut(destination_start..destination_end)
                .ok_or_else(|| io::Error::other("armor line is out of range"))?;
            let source = bytes
                .get(offset..offset + copied)
                .ok_or_else(|| io::Error::other("armor input is out of range"))?;
            destination.copy_from_slice(source);
            self.pending_length = destination_end;
            offset = offset
                .checked_add(copied)
                .ok_or_else(|| io::Error::other("armor input length overflow"))?;
            if self.pending_length == ARMOR_BINARY_LINE_LENGTH {
                self.flush_pending().map_err(age_error_into_io)?;
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use {
        chacha20poly1305::{
            ChaCha20Poly1305, Nonce,
            aead::{Aead, KeyInit},
        },
        zeroize::Zeroizing,
    };

    use super::*;
    use crate::{
        codec::{STREAM_CHUNK_SIZE as CHUNK_SIZE, STREAM_TAG_LENGTH as TAG_LENGTH},
        crypto::hkdf_sha256,
        streaming::build_chunk_nonce,
    };

    fn decrypt_payload(
        input: &mut impl Read,
        output: &mut impl Write,
        file_key: &[u8],
        options: AgeReadOptions,
    ) -> Result<()> {
        let mut reader = AgeDecryptReader::from_file_key(input, file_key, options)?;
        io::copy(&mut reader, output)?;
        Ok(())
    }

    fn encrypt_test_payload(plaintext: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        encrypt_payload(&mut Cursor::new(plaintext), &mut output, &[0x42; 16])
            .expect("encrypt payload");
        output
    }

    #[test]
    fn stream_nonce_is_three_zeroes_big_endian_counter_and_final_flag() {
        let mut nonce = [0xff; 12];
        build_chunk_nonce(0x0102_0304_0506_0708, false, &mut nonce);
        assert_eq!(nonce, [0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0]);
        build_chunk_nonce(0x0102_0304_0506_0708, true, &mut nonce);
        assert_eq!(nonce, [0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 1]);
    }

    #[test]
    fn stream_chunk_boundaries_match_go() {
        for size in [
            0,
            CHUNK_SIZE - 1,
            CHUNK_SIZE,
            CHUNK_SIZE + 1,
            CHUNK_SIZE * 2,
        ] {
            let plaintext = vec![0x6d; size];
            let encrypted = encrypt_test_payload(&plaintext);
            let chunks = if size == 0 {
                1usize
            } else {
                size.div_ceil(CHUNK_SIZE)
            };
            assert_eq!(
                encrypted.len(),
                PAYLOAD_NONCE_LENGTH + size + chunks * TAG_LENGTH
            );

            let mut decrypted = Vec::new();
            decrypt_payload(
                &mut Cursor::new(encrypted.as_slice()),
                &mut decrypted,
                &[0x42; 16],
                AgeReadOptions::default(),
            )
            .expect("decrypt payload");
            assert_eq!(decrypted, plaintext);
        }
    }

    #[test]
    fn stream_rejects_trailing_and_empty_nonfinal_chunks() {
        let mut with_trailing = encrypt_test_payload(&[]);
        with_trailing.push(0x42);
        let mut output = Vec::new();
        assert!(
            decrypt_payload(
                &mut Cursor::new(with_trailing.as_slice()),
                &mut output,
                &[0x42; 16],
                AgeReadOptions::default(),
            )
            .is_err()
        );

        let source = vec![0x6d; CHUNK_SIZE + 1];
        let encrypted = encrypt_test_payload(&source);
        let first_chunk_end = PAYLOAD_NONCE_LENGTH + CHUNK_SIZE + TAG_LENGTH;
        let payload_key = Zeroizing::new(
            hkdf_sha256(&[0x42; 16], &encrypted[..PAYLOAD_NONCE_LENGTH], b"payload")
                .expect("payload key"),
        );
        let cipher = ChaCha20Poly1305::new_from_slice(&payload_key[..]).expect("cipher");
        let mut chunk_nonce = [0u8; 12];
        build_chunk_nonce(1, true, &mut chunk_nonce);
        let nonce = Nonce::try_from(&chunk_nonce[..]).expect("chunk nonce");
        let empty_final = cipher.encrypt(&nonce, &[] as &[u8]).expect("empty final");
        let mut malformed = encrypted[..first_chunk_end].to_vec();
        malformed.extend_from_slice(&empty_final);
        let mut output = Vec::new();
        assert!(
            decrypt_payload(
                &mut Cursor::new(malformed.as_slice()),
                &mut output,
                &[0x42; 16],
                AgeReadOptions::default(),
            )
            .is_err()
        );
    }

    #[test]
    fn stream_rejects_a_full_chunk_without_a_final_marker() {
        let plaintext = vec![0x6d; CHUNK_SIZE];
        let encrypted = encrypt_test_payload(&plaintext);
        let payload_key = Zeroizing::new(
            hkdf_sha256(&[0x42; 16], &encrypted[..PAYLOAD_NONCE_LENGTH], b"payload")
                .expect("payload key"),
        );
        let cipher = ChaCha20Poly1305::new_from_slice(&payload_key[..]).expect("cipher");
        let mut chunk_nonce = [0u8; 12];
        build_chunk_nonce(0, false, &mut chunk_nonce);
        let nonce = Nonce::try_from(&chunk_nonce[..]).expect("chunk nonce");
        let nonfinal = cipher
            .encrypt(&nonce, plaintext.as_slice())
            .expect("non-final chunk");
        let mut malformed = encrypted[..PAYLOAD_NONCE_LENGTH].to_vec();
        malformed.extend_from_slice(&nonfinal);
        let mut output = Vec::new();
        assert!(
            decrypt_payload(
                &mut Cursor::new(malformed.as_slice()),
                &mut output,
                &[0x42; 16],
                AgeReadOptions::default(),
            )
            .is_err()
        );
    }
}
