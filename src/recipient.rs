//! Age recipient construction and stanza wrapping.

#![allow(clippy::explicit_auto_deref)]

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

use crate::{
    bech32,
    codec::encode_raw,
    crypto::{
        FILE_KEY_LENGTH, X25519_LABEL, aead_encrypt, derive_scrypt_key, hkdf_sha256, random_array,
        x25519_base, x25519_shared,
    },
    error::{AgeError, Result},
    header::Stanza,
    pq, tagged,
};

#[cfg(feature = "ssh")]
use {
    crate::{
        crypto::{SSH_ED25519_LABEL, rsa_oaep_encrypt, ssh_fingerprint},
        ssh::{self, SshEd25519Key, SshEd25519PublicKey, SshRsaKey, SshRsaPublicKey},
    },
    rsa::{PublicKey as RsaPublicKey, traits::PublicKeyParts as _},
};

/// The default scrypt work factor used by age.
pub const DEFAULT_SCRYPT_WORK_FACTOR: u32 = 18;
/// The smallest accepted scrypt work factor.
pub const MIN_SCRYPT_WORK_FACTOR: u32 = 1;
/// The largest accepted scrypt work factor.
pub const MAX_SCRYPT_WORK_FACTOR: u32 = 30;

/// The default maximum scrypt work factor accepted by passphrase identities.
pub const DEFAULT_MAX_SCRYPT_WORK_FACTOR: u32 = 22;

/// The label used by post-quantum age recipients.
///
/// Hybrid recipients may only be combined with other recipients carrying the
/// same label. This prevents a file from accidentally being encrypted to a
/// classic recipient and thereby losing its post-quantum security.
pub const POSTQUANTUM_LABEL: &str = "postquantum";

const NO_RECIPIENT_LABELS: &[&str] = &[];
const POSTQUANTUM_RECIPIENT_LABELS: &[&str] = &[POSTQUANTUM_LABEL];

/// A recipient that can wrap an age file key.
#[derive(Clone)]
pub struct AgeRecipient {
    inner: RecipientInner,
}

#[derive(Clone)]
enum RecipientInner {
    /// A native age X25519 recipient.
    X25519 {
        /// The recipient's 32-byte X25519 public key.
        public_key: [u8; 32],
    },
    /// A post-quantum ML-KEM-768 + X25519 hybrid recipient.
    Hybrid(Box<pq::HybridPublicKey>),
    /// A tagged P-256 recipient.
    P256Tag {
        /// The compressed SEC-1 P-256 public key.
        public_key: [u8; 33],
    },
    /// A tagged hybrid ML-KEM-768 + P-256 recipient.
    MlKem768P256Tag {
        /// The concatenated ML-KEM-768 and uncompressed P-256 public keys.
        public_key: Vec<u8>,
    },
    /// A passphrase recipient using scrypt.
    Scrypt {
        /// UTF-8 passphrase bytes.
        password: Vec<u8>,
        /// The base-two logarithm of the scrypt cost.
        work_factor: u32,
    },
    /// An SSH Ed25519 recipient.
    #[cfg(feature = "ssh")]
    SshEd25519 {
        /// The Ed25519 key converted to X25519.
        curve25519_public_key: [u8; 32],
        /// The original SSH wire public-key blob.
        wire_key: Vec<u8>,
    },
    /// An SSH RSA recipient.
    #[cfg(feature = "ssh")]
    SshRsa(Box<SshRsaPublicKey>),
}

impl fmt::Debug for AgeRecipient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            RecipientInner::Scrypt { work_factor, .. } => {
                write!(formatter, "scrypt(work_factor={work_factor})")
            }
            _ => formatter.write_str(self.kind()),
        }
    }
}

impl Drop for AgeRecipient {
    fn drop(&mut self) {
        if let RecipientInner::Scrypt { password, .. } = &mut self.inner {
            password.zeroize();
        }
    }
}

impl crate::Recipient for AgeRecipient {
    fn wrap(&self, file_key: &[u8]) -> Result<Vec<Stanza>> {
        AgeRecipient::wrap(self, file_key).map(|stanza| vec![stanza])
    }

    fn labels(&self) -> &'static [&'static str] {
        AgeRecipient::labels(self)
    }

    fn wrap_with_labels(&self, file_key: &[u8]) -> Result<(Vec<Stanza>, Vec<String>)> {
        let (stanza, labels) = AgeRecipient::wrap_with_labels(self, file_key)?;
        Ok((vec![stanza], labels))
    }
}

impl AgeRecipient {
    fn with_inner(inner: RecipientInner) -> Self {
        Self { inner }
    }

    /// Parses a native, hybrid, or tagged age Bech32 public key.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] when the Bech32 value is invalid or its payload is
    /// not a supported recipient key. Without the `ssh` feature, SSH Ed25519
    /// and RSA lines return [`AgeError::Unsupported`].
    pub fn from_public_key(public_key: impl AsRef<str>) -> Result<Self> {
        let public_key = public_key.as_ref();
        #[cfg(not(feature = "ssh"))]
        if public_key
            .split_whitespace()
            .any(|field| matches!(field, "ssh-ed25519" | "ssh-rsa"))
        {
            return Err(AgeError::Unsupported(
                "SSH recipients require the `ssh` feature",
            ));
        }
        let (hrp, bytes) = bech32::decode(public_key)?;
        match hrp.as_str() {
            "age" => {
                if bytes.len() != 32 {
                    return Err(AgeError::InvalidKey("invalid age public key"));
                }
                let public_key: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| AgeError::InvalidKey("invalid age public key"))?;
                Ok(Self::from_x25519_bytes(public_key))
            }
            "age1pq" => Self::from_hybrid_public_key_bytes(bytes),
            tagged::CLASSIC_HRP => Self::from_p256_tag_public_key_bytes(bytes),
            tagged::HYBRID_HRP => Self::from_tagged_hybrid_public_key_bytes(bytes),
            _ => Err(AgeError::InvalidKey("invalid age public key")),
        }
    }

    /// Parses a post-quantum age Bech32 public key (`age1pq1...` or `age1tagpq1...`).
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidKey`] when the Bech32 value is malformed or
    /// encodes a classic non-post-quantum recipient.
    pub fn from_post_quantum_public_key(public_key: impl AsRef<str>) -> Result<Self> {
        let recipient = Self::from_public_key(public_key)?;
        if recipient.is_post_quantum() {
            Ok(recipient)
        } else {
            Err(AgeError::InvalidKey("recipient is not post-quantum"))
        }
    }

    /// Parses either tagged Bech32 recipient format.
    ///
    /// The classic format uses the `age1tag1` HRP and the hybrid format uses
    /// `age1tagpq1`.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidKey`] unless the input is a valid tagged
    /// recipient.
    pub fn from_tagged_public_key(public_key: impl AsRef<str>) -> Result<Self> {
        let recipient = Self::from_public_key(public_key)?;
        if recipient.is_tagged() {
            Ok(recipient)
        } else {
            Err(AgeError::InvalidKey("invalid age tagged public key"))
        }
    }

    /// Parses a classic tagged P-256 Bech32 public key.
    ///
    /// Classic (non-post-quantum) encryption is supported for interoperability
    /// today and is planned for deprecation in a future release. Prefer
    /// post-quantum recipients for new data.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidKey`] unless the input has the `age1tag1`
    /// HRP and contains a valid compressed P-256 public key.
    pub fn from_p256_tag_public_key(public_key: impl AsRef<str>) -> Result<Self> {
        let recipient = Self::from_public_key(public_key)?;
        if recipient.is_p256_tag() {
            Ok(recipient)
        } else {
            Err(AgeError::InvalidKey("invalid age tagged P-256 public key"))
        }
    }

    /// Creates a classic tagged P-256 recipient from a compressed public key.
    ///
    /// Classic (non-post-quantum) encryption is supported for interoperability
    /// today and is planned for deprecation in a future release. Prefer
    /// post-quantum recipients for new data.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidKey`] unless the input is a valid 33-byte
    /// compressed P-256 point.
    pub fn from_p256_tag_public_key_bytes(public_key: impl AsRef<[u8]>) -> Result<Self> {
        Ok(Self::with_inner(RecipientInner::P256Tag {
            public_key: tagged::classic_public_key_from_bytes(public_key.as_ref())?,
        }))
    }

    /// Parses a hybrid tagged ML-KEM-768 + P-256 Bech32 public key.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidKey`] unless the input has the
    /// `age1tagpq1` HRP and contains a valid 1249-byte public key.
    pub fn from_tagged_hybrid_public_key(public_key: impl AsRef<str>) -> Result<Self> {
        let recipient = Self::from_public_key(public_key)?;
        if recipient.is_tagged_hybrid() {
            Ok(recipient)
        } else {
            Err(AgeError::InvalidKey("invalid age tagged hybrid public key"))
        }
    }

    /// Creates a hybrid tagged recipient from its concatenated raw public key.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidKey`] unless the input is a valid 1249-byte
    /// ML-KEM-768 + P-256 public key.
    pub fn from_tagged_hybrid_public_key_bytes(public_key: impl AsRef<[u8]>) -> Result<Self> {
        Ok(Self::with_inner(RecipientInner::MlKem768P256Tag {
            public_key: tagged::hybrid_public_key_from_bytes(public_key.as_ref())?,
        }))
    }

    /// Creates a tagged recipient from a raw public key.
    ///
    /// A 33-byte payload is interpreted as a classic P-256 key; a 1249-byte
    /// payload is interpreted as the hybrid ML-KEM-768 + P-256 format.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidKey`] for an unsupported length or invalid
    /// key material.
    pub fn from_tagged_public_key_bytes(public_key: impl AsRef<[u8]>) -> Result<Self> {
        let public_key = public_key.as_ref();
        match public_key.len() {
            tagged::CLASSIC_PUBLIC_KEY_LENGTH => Self::from_p256_tag_public_key_bytes(public_key),
            tagged::HYBRID_PUBLIC_KEY_LENGTH => {
                Self::from_tagged_hybrid_public_key_bytes(public_key)
            }
            _ => Err(AgeError::InvalidKey("invalid age tagged public key")),
        }
    }

    /// Parses a post-quantum hybrid Bech32 public key.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidKey`] unless the input has the `age1pq` HRP
    /// and contains a valid 1216-byte XWing public key.
    pub fn from_hybrid_public_key(public_key: impl AsRef<str>) -> Result<Self> {
        let recipient = Self::from_public_key(public_key)?;
        if matches!(recipient.inner, RecipientInner::Hybrid(_)) {
            Ok(recipient)
        } else {
            Err(AgeError::InvalidKey("invalid age hybrid public key"))
        }
    }

    /// Creates a post-quantum recipient from raw XWing public-key bytes.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidKey`] when the bytes are not a valid 1216-byte
    /// XWing public key.
    pub fn from_hybrid_public_key_bytes(public_key: impl AsRef<[u8]>) -> Result<Self> {
        Ok(Self::from_hybrid_key(pq::public_key_from_bytes(
            public_key.as_ref(),
        )?))
    }

    pub(crate) fn from_hybrid_key(public_key: pq::HybridPublicKey) -> Self {
        Self::with_inner(RecipientInner::Hybrid(Box::new(public_key)))
    }

    /// Returns the raw XWing public-key bytes for a hybrid recipient.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::Unsupported`] for non-hybrid recipients.
    pub fn hybrid_public_key_bytes(&self) -> Result<Vec<u8>> {
        match &self.inner {
            RecipientInner::Hybrid(public_key) => Ok(pq::public_key_bytes(public_key)),
            _ => Err(AgeError::Unsupported(
                "only hybrid recipients have an XWing public key",
            )),
        }
    }

    /// Returns the Bech32 public key or a comment-free SSH `authorized_keys` line.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::Unsupported`] for passphrase recipients or an
    /// encoding error for an invalid public key.
    pub fn to_public_key(&self) -> Result<String> {
        match &self.inner {
            RecipientInner::X25519 { public_key } => bech32::encode("age", public_key),
            RecipientInner::Hybrid(public_key) => {
                bech32::encode("age1pq", &pq::public_key_bytes(public_key))
            }
            RecipientInner::P256Tag { public_key } => {
                bech32::encode(tagged::CLASSIC_HRP, public_key)
            }
            RecipientInner::MlKem768P256Tag { public_key } => {
                bech32::encode(tagged::HYBRID_HRP, public_key)
            }
            #[cfg(feature = "ssh")]
            RecipientInner::SshEd25519 { wire_key, .. } => ssh::public_key_line(wire_key),
            #[cfg(feature = "ssh")]
            RecipientInner::SshRsa(key) => key.to_public_key(),
            RecipientInner::Scrypt { .. } => Err(AgeError::Unsupported(
                "passphrase recipients have no public key",
            )),
        }
    }

    /// Creates a native recipient from raw X25519 bytes.
    ///
    /// Classic (non-post-quantum) encryption is supported for interoperability
    /// today and is planned for deprecation in a future release. Prefer
    /// post-quantum recipients for new data.
    #[must_use]
    pub fn from_x25519_bytes(public_key: [u8; 32]) -> Self {
        Self::with_inner(RecipientInner::X25519 { public_key })
    }

    /// Creates a passphrase recipient with an explicit scrypt work factor.
    ///
    /// The work factor is `log2(N)` and must be in the inclusive range 1..=30.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::EmptyPassphrase`] for an empty passphrase and
    /// [`AgeError::InvalidWorkFactor`] for an unsupported factor.
    pub fn from_passphrase(passphrase: &str, work_factor: u32) -> Result<Self> {
        if passphrase.is_empty() {
            return Err(AgeError::EmptyPassphrase);
        }
        validate_work_factor(work_factor)?;
        Ok(Self::with_inner(RecipientInner::Scrypt {
            password: passphrase.as_bytes().to_vec(),
            work_factor,
        }))
    }

    /// Creates a passphrase recipient with age's default work factor 18.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::EmptyPassphrase`] for an empty passphrase and
    /// [`AgeError::InvalidWorkFactor`] for an unsupported factor.
    pub fn from_passphrase_default(passphrase: &str) -> Result<Self> {
        Self::from_passphrase(passphrase, DEFAULT_SCRYPT_WORK_FACTOR)
    }

    /// Parses an SSH Ed25519 or RSA authorized-key line.
    ///
    /// Classic (non-post-quantum) encryption is supported for interoperability
    /// today and is planned for deprecation in a future release. Prefer
    /// post-quantum recipients for new data.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for unsupported, malformed, undersized, or
    /// non-canonical SSH keys.
    #[cfg(feature = "ssh")]
    pub fn from_ssh_public_key(public_key: impl AsRef<str>) -> Result<Self> {
        let trimmed = public_key.as_ref().trim();
        let has_kind = |kind: &str| trimmed.split_whitespace().any(|field| field == kind);
        if has_kind("ssh-ed25519") {
            let key = SshEd25519Key::parse_public_key(trimmed)?;
            return Ok(Self::from_ssh_ed25519_key(key));
        }
        if has_kind("ssh-rsa") {
            let key = SshRsaKey::parse_public_key(trimmed)?;
            return Ok(Self::from_ssh_rsa_key(key));
        }
        Err(AgeError::InvalidKey(
            "only ssh-ed25519 and ssh-rsa keys are supported",
        ))
    }

    /// Creates an SSH Ed25519 recipient from parsed key material.
    ///
    /// Classic (non-post-quantum) encryption is supported for interoperability
    /// today and is planned for deprecation in a future release. Prefer
    /// post-quantum recipients for new data.
    #[cfg(feature = "ssh")]
    #[must_use]
    pub fn from_ssh_ed25519_key(key: SshEd25519PublicKey) -> Self {
        Self::from_ssh_ed25519_parts(key.curve25519_public_key, key.wire_key)
    }

    #[cfg(feature = "ssh")]
    pub(crate) fn from_ssh_ed25519_parts(
        curve25519_public_key: [u8; 32],
        wire_key: Vec<u8>,
    ) -> Self {
        Self::with_inner(RecipientInner::SshEd25519 {
            curve25519_public_key,
            wire_key,
        })
    }

    /// Creates an SSH RSA recipient from parsed key material.
    ///
    /// Classic (non-post-quantum) encryption is supported for interoperability
    /// today and is planned for deprecation in a future release. Prefer
    /// post-quantum recipients for new data.
    #[cfg(feature = "ssh")]
    #[must_use]
    pub fn from_ssh_rsa_key(key: SshRsaPublicKey) -> Self {
        Self::with_inner(RecipientInner::SshRsa(Box::new(key)))
    }

    #[cfg(feature = "ssh")]
    pub(crate) fn ssh_stanza_shape(&self) -> Option<(&[u8], usize, usize)> {
        match &self.inner {
            RecipientInner::SshEd25519 { wire_key, .. } => Some((wire_key, 2, 32)),
            RecipientInner::SshRsa(key) => Some((&key.wire_key, 1, key.key().size())),
            _ => None,
        }
    }

    /// Returns the age recipient type name.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match &self.inner {
            RecipientInner::X25519 { .. } => "X25519",
            RecipientInner::Hybrid(_) => "mlkem768x25519",
            RecipientInner::P256Tag { .. } => "p256tagv2",
            RecipientInner::MlKem768P256Tag { .. } => "mlkem768p256tagv2",
            RecipientInner::Scrypt { .. } => "scrypt",
            #[cfg(feature = "ssh")]
            RecipientInner::SshEd25519 { .. } => "ssh-ed25519",
            #[cfg(feature = "ssh")]
            RecipientInner::SshRsa(_) => "ssh-rsa",
        }
    }

    /// Returns whether this is a passphrase recipient.
    #[must_use]
    pub fn is_scrypt(&self) -> bool {
        matches!(self.inner, RecipientInner::Scrypt { .. })
    }

    /// Returns whether this is a post-quantum hybrid recipient.
    #[must_use]
    pub fn is_hybrid(&self) -> bool {
        matches!(
            self.inner,
            RecipientInner::Hybrid(_) | RecipientInner::MlKem768P256Tag { .. }
        )
    }

    /// Returns whether this recipient is post-quantum safe (`mlkem768x25519`,
    /// `mlkem768p256tagv2`, or `scrypt`).
    #[must_use]
    pub fn is_post_quantum(&self) -> bool {
        self.is_hybrid() || self.is_scrypt()
    }

    /// Returns whether this is one of the tagged recipient formats.
    #[must_use]
    pub fn is_tagged(&self) -> bool {
        self.is_p256_tag() || self.is_tagged_hybrid()
    }

    /// Returns whether this is a classic tagged P-256 recipient.
    #[must_use]
    pub fn is_p256_tag(&self) -> bool {
        matches!(self.inner, RecipientInner::P256Tag { .. })
    }

    /// Returns whether this is a hybrid tagged ML-KEM-768 + P-256 recipient.
    #[must_use]
    pub fn is_tagged_hybrid(&self) -> bool {
        matches!(self.inner, RecipientInner::MlKem768P256Tag { .. })
    }

    /// Computes the four-byte v2 tag (`p256tagv2` / `mlkem768p256tagv2`) for an
    /// HPKE encapsulated key.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidFormat`] for a malformed encapsulated key and
    /// [`AgeError::Unsupported`] for non-tagged recipients.
    pub fn tag_v2(&self, encapsulated_key: &[u8]) -> Result<Vec<u8>> {
        self.tag_v2_bytes(encapsulated_key).map(|tag| tag.to_vec())
    }

    /// Computes the four-byte v2 tag (`TagV2`) as a fixed-size array.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`AgeRecipient::tag_v2`].
    pub fn tag_v2_bytes(&self, encapsulated_key: &[u8]) -> Result<[u8; 4]> {
        match &self.inner {
            RecipientInner::P256Tag { public_key } => {
                tagged::classic_tag_v2(public_key, encapsulated_key)
            }
            RecipientInner::MlKem768P256Tag { public_key } => {
                tagged::hybrid_tag_v2(public_key, encapsulated_key)
            }
            _ => Err(AgeError::Unsupported("only tagged recipients have a tag")),
        }
    }

    /// Computes the four-byte legacy v1 tag (`p256tag` / `mlkem768p256tag`) for
    /// decrypting files encrypted prior to `TagV2`.
    ///
    /// New encryption uses [`AgeRecipient::tag_v2`].
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidFormat`] for a malformed encapsulated key and
    /// [`AgeError::Unsupported`] for non-tagged recipients.
    pub fn tag(&self, encapsulated_key: &[u8]) -> Result<Vec<u8>> {
        self.tag_bytes(encapsulated_key).map(|tag| tag.to_vec())
    }

    /// Computes the four-byte tag as a fixed-size array.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`AgeRecipient::tag`].
    pub fn tag_bytes(&self, encapsulated_key: &[u8]) -> Result<[u8; 4]> {
        match &self.inner {
            RecipientInner::P256Tag { public_key } => {
                tagged::classic_tag(public_key, encapsulated_key)
            }
            RecipientInner::MlKem768P256Tag { public_key } => {
                tagged::hybrid_tag(public_key, encapsulated_key)
            }
            _ => Err(AgeError::Unsupported("only tagged recipients have a tag")),
        }
    }

    /// Returns the raw public-key bytes for a tagged recipient.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::Unsupported`] for non-tagged recipients.
    pub fn tagged_public_key_bytes(&self) -> Result<Vec<u8>> {
        match &self.inner {
            RecipientInner::P256Tag { public_key } => Ok(public_key.to_vec()),
            RecipientInner::MlKem768P256Tag { public_key } => Ok(public_key.clone()),
            _ => Err(AgeError::Unsupported(
                "only tagged recipients have a tagged public key",
            )),
        }
    }

    /// Returns the static compatibility labels for this recipient.
    ///
    /// All recipients in one encryption operation must have identical label
    /// sets. In particular, the `postquantum` label prevents a hybrid
    /// recipient from being mixed with a classic recipient.
    /// Passphrase recipients also generate a fresh uniqueness label on wrap.
    #[must_use]
    pub fn labels(&self) -> &'static [&'static str] {
        if self.is_post_quantum() {
            POSTQUANTUM_RECIPIENT_LABELS
        } else {
            NO_RECIPIENT_LABELS
        }
    }

    /// Returns whether this recipient can be combined with `other`.
    #[must_use]
    pub fn compatible_with(&self, other: &Self) -> bool {
        !self.is_scrypt() && !other.is_scrypt() && self.labels() == other.labels()
    }

    /// Validates that all recipients have the same compatibility labels.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidKey`] when a post-quantum recipient would be
    /// mixed with a classic recipient, or [`AgeError::MixedScrypt`] when a
    /// passphrase recipient is combined with another recipient.
    pub fn validate_labels(recipients: &[Self]) -> Result<()> {
        let Some(first) = recipients.first() else {
            return Ok(());
        };
        if recipients.len() > 1 && recipients.iter().any(Self::is_scrypt) {
            return Err(AgeError::MixedScrypt);
        }
        if recipients
            .iter()
            .all(|recipient| recipient.labels() == first.labels())
        {
            Ok(())
        } else {
            Err(AgeError::InvalidKey(
                "can't mix post-quantum and classic recipients",
            ))
        }
    }

    /// Wraps a file key and returns the stanza with its compatibility labels.
    ///
    /// Passphrase recipients include a fresh random label to prevent mixing.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`AgeRecipient::wrap`].
    pub fn wrap_with_labels(&self, file_key: &[u8]) -> Result<(Stanza, Vec<String>)> {
        let stanza = self.wrap(file_key)?;
        if self.is_scrypt() {
            use std::fmt::Write as _;
            let mut unique = String::with_capacity(32);
            for byte in random_array::<16>()? {
                write!(unique, "{byte:02x}").expect("hex formatting");
            }
            return Ok((stanza, vec![unique, POSTQUANTUM_LABEL.to_owned()]));
        }
        Ok((
            stanza,
            self.labels().iter().map(ToString::to_string).collect(),
        ))
    }

    /// Wraps a 16-byte file key in a recipient stanza.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError`] for an invalid file-key length, failed entropy,
    /// invalid X25519 exchange, or rejected cryptographic operation.
    pub fn wrap(&self, file_key: &[u8]) -> Result<Stanza> {
        if file_key.len() != FILE_KEY_LENGTH {
            return Err(AgeError::InvalidKey("age file keys are 16 bytes"));
        }
        match &self.inner {
            RecipientInner::X25519 { public_key } => wrap_x25519(public_key, file_key),
            RecipientInner::Hybrid(public_key) => pq::wrap(public_key, file_key),
            RecipientInner::P256Tag { public_key } => tagged::wrap_classic(public_key, file_key),
            RecipientInner::MlKem768P256Tag { public_key } => {
                tagged::wrap_hybrid(public_key, file_key)
            }
            RecipientInner::Scrypt {
                password,
                work_factor,
            } => wrap_scrypt(password, *work_factor, file_key),
            #[cfg(feature = "ssh")]
            RecipientInner::SshEd25519 {
                curve25519_public_key,
                wire_key,
            } => wrap_ssh_ed25519(curve25519_public_key, wire_key, file_key),
            #[cfg(feature = "ssh")]
            RecipientInner::SshRsa(key) => wrap_ssh_rsa(key.key(), &key.wire_key, file_key),
        }
    }
}

/// Validates a scrypt work factor.
///
/// # Errors
///
/// Returns [`AgeError::InvalidWorkFactor`] unless `work_factor` is in 1..=30.
pub fn validate_work_factor(work_factor: u32) -> Result<()> {
    if (MIN_SCRYPT_WORK_FACTOR..=MAX_SCRYPT_WORK_FACTOR).contains(&work_factor) {
        Ok(())
    } else {
        Err(AgeError::InvalidWorkFactor)
    }
}

fn wrap_x25519(public_key: &[u8; 32], file_key: &[u8]) -> Result<Stanza> {
    let ephemeral_secret = Zeroizing::new(random_array::<32>()?);
    let ephemeral_share = Zeroizing::new(x25519_base(&*ephemeral_secret));
    let shared = x25519_shared(&*ephemeral_secret, public_key).ok_or(AgeError::Crypto(
        "X25519 produced an all-zero shared secret",
    ))?;
    let mut salt = Zeroizing::new(Vec::with_capacity(64));
    salt.extend_from_slice(&*ephemeral_share);
    salt.extend_from_slice(public_key);
    let wrap_key = Zeroizing::new(hkdf_sha256(&*shared, &salt[..], X25519_LABEL)?);
    let body = aead_encrypt(&*wrap_key, file_key)?;
    Ok(Stanza::new("X25519", [encode_raw(&*ephemeral_share)], body))
}

fn wrap_scrypt(password: &[u8], work_factor: u32, file_key: &[u8]) -> Result<Stanza> {
    validate_work_factor(work_factor)?;
    let salt = Zeroizing::new(random_array::<16>()?);
    let wrap_key = derive_scrypt_key(password, &salt[..], work_factor)?;
    let body = aead_encrypt(&*wrap_key, file_key)?;
    Ok(Stanza::new(
        "scrypt",
        [encode_raw(&salt[..]), work_factor.to_string()],
        body,
    ))
}

#[cfg(feature = "ssh")]
fn wrap_ssh_ed25519(public_key: &[u8; 32], wire_key: &[u8], file_key: &[u8]) -> Result<Stanza> {
    let ephemeral_secret = Zeroizing::new(random_array::<32>()?);
    let ephemeral_share = Zeroizing::new(x25519_base(&*ephemeral_secret));
    let shared = x25519_shared(&*ephemeral_secret, public_key).ok_or(AgeError::Crypto(
        "X25519 produced an all-zero shared secret",
    ))?;
    let tweak = Zeroizing::new(hkdf_sha256(&[], wire_key, SSH_ED25519_LABEL)?);
    let tweaked = x25519_shared(&*tweak, &*shared).ok_or(AgeError::Crypto(
        "SSH Ed25519 tweak produced an all-zero secret",
    ))?;
    let mut salt = Zeroizing::new(Vec::with_capacity(64));
    salt.extend_from_slice(&*ephemeral_share);
    salt.extend_from_slice(public_key);
    let wrap_key = Zeroizing::new(hkdf_sha256(&*tweaked, &salt[..], SSH_ED25519_LABEL)?);
    let body = aead_encrypt(&*wrap_key, file_key)?;
    let fingerprint = ssh_fingerprint(wire_key);
    Ok(Stanza::new(
        "ssh-ed25519",
        [fingerprint, encode_raw(&*ephemeral_share)],
        body,
    ))
}

#[cfg(feature = "ssh")]
fn wrap_ssh_rsa(public_key: &RsaPublicKey, wire_key: &[u8], file_key: &[u8]) -> Result<Stanza> {
    ssh::validate_ssh_rsa_modulus(public_key.n().as_ref().bit_width() as usize)?;
    let body = rsa_oaep_encrypt(public_key, file_key)?;
    Ok(Stanza::new("ssh-rsa", [ssh_fingerprint(wire_key)], body))
}
