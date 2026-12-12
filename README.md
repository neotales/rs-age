# neotales-age

Encrypt and decrypt age v1 files in Rust with post-quantum keys or passphrases.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-age)

[![crates.io](https://img.shields.io/crates/v/neotales-age)](https://crates.io/crates/neotales-age) [![docs.rs](https://docs.rs/neotales-age/badge.svg)](https://docs.rs/neotales-age) [![CI](https://github.com/neotales/rs-age/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/neotales/rs-age/actions/workflows/ci.yml?query=branch%3Adev)

By [x0craft](https://github.com/x0craft).

## Install

```sh
cargo add neotales-age
```

The default `ssh` feature enables SSH Ed25519 and RSA keys, including OpenSSH
private-key import. Set `default-features = false` in `Cargo.toml` (or use
`cargo add neotales-age --no-default-features`) to drop SSH/RSA/OpenSSH dependencies.
Header inspection still recognizes SSH stanzas by name.

## What you can do 🔐

**Encrypt to one or more post-quantum keys.** `AgeKey::generate()` creates an
ML-KEM-768 + X25519 key pair (`age1pq1...` and `AGE-SECRET-KEY-PQ-1...`).
Pass the public keys as recipients. Any one matching identity can decrypt.

```rust
use neotales_age::{AgeFile, AgeIdentity, AgeKey, AgeRecipient};

fn main() -> neotales_age::Result<()> {
    let alice = AgeKey::generate()?;
    let bob = AgeKey::generate()?;
    let recipients = [
        AgeRecipient::from_public_key(&alice.public_key)?,
        AgeRecipient::from_public_key(&bob.public_key)?,
    ];
    let ciphertext = AgeFile::encrypt(b"for both of you", &recipients)?;
    let identity = AgeIdentity::from_private_key(&bob.private_key)?;
    assert_eq!(AgeFile::decrypt(&ciphertext, &[identity])?, b"for both of you");
    Ok(())
}
```

**Stream large files.** The streaming types process the payload a chunk at a
time. `AgeFile::encrypt` and `AgeFile::decrypt` buffer their results. Call
`finish()` to write the final chunk, and read through EOF to detect truncation
or trailing data. Treat any plaintext written before an error as incomplete.

```rust
use neotales_age::{AgeDecryptReader, AgeEncryptWriter, AgeIdentity, AgeKey, AgeRecipient};
use std::io::{self, Write};

fn main() -> neotales_age::Result<()> {
    let key = AgeKey::generate()?;
    let recipient = AgeRecipient::from_public_key(&key.public_key)?;
    let identity = AgeIdentity::from_private_key(&key.private_key)?;

    let mut ciphertext = Vec::new(); // Use a file for large inputs.
    {
        let mut writer = AgeEncryptWriter::new(&mut ciphertext, &[recipient])?;
        writer.write_all(b"streamed message")?;
        writer.finish()?;
    }

    let mut reader = AgeDecryptReader::new(ciphertext.as_slice(), &[identity])?;
    io::copy(&mut reader, &mut io::stdout().lock())?;
    Ok(())
}
```

**Send ciphertext as text.** `encrypt_armored` emits strict ASCII armor,
and `decrypt_armored` reads it. To decode armor incrementally instead, wrap the
source in `AgeArmorReader` and pass it to `AgeDecryptReader`.

```rust
use neotales_age::{AgeArmorReader, AgeDecryptReader, AgeFile, AgeIdentity, AgeKey, AgeRecipient};
use std::io::Read;

fn main() -> neotales_age::Result<()> {
    let key = AgeKey::generate()?;
    let recipient = AgeRecipient::from_public_key(&key.public_key)?;
    let identity = AgeIdentity::from_private_key(&key.private_key)?;
    let armored = AgeFile::encrypt_armored(b"copy me", &[recipient])?;
    let identities = [identity];
    assert_eq!(AgeFile::decrypt_armored(&armored, &identities)?, b"copy me");

    let binary = AgeArmorReader::new(armored.as_bytes());
    let mut reader = AgeDecryptReader::new(binary, &identities)?;
    let mut plaintext = Vec::new();
    reader.read_to_end(&mut plaintext)?;
    assert_eq!(plaintext, b"copy me");
    Ok(())
}
```

**Encrypt with a passphrase.** `from_passphrase_default` uses scrypt with a work
factor of 18. Use `AgeRecipient::from_passphrase(passphrase, work_factor)` to
set `log2(N)` explicitly. A passphrase recipient must be the only recipient.

```rust
use neotales_age::{AgeFile, AgeIdentity, AgeRecipient};

fn main() -> neotales_age::Result<()> {
    let passphrase = "example only; prompt the user in an application";
    let recipient = AgeRecipient::from_passphrase_default(passphrase)?;
    let identity = AgeIdentity::from_passphrase(passphrase)?;
    let ciphertext = AgeFile::encrypt(b"private note", &[recipient])?;
    assert_eq!(AgeFile::decrypt(&ciphertext, &[identity])?, b"private note");
    Ok(())
}
```

**Inspect a header.** `AgeFile::inspect` classifies recipient stanza types by
syntax. It does not authenticate the header or establish post-quantum security.

**Accept only post-quantum public keys.** `parse_post_quantum_recipients` accepts
`age1pq1...` and tagged hardware recipients (`age1tagpq1...`). Tagged hardware
recipients are encryption-only in this crate and emit TagV2 stanzas.

**Use plugins or existing SSH identities.** `PluginRecipient` and
`PluginIdentity` delegate to age plugins. `AgeIdentity::from_ssh_private_key`
reads OpenSSH Ed25519 and RSA identities. SSH encryption via
`AgeRecipient::from_ssh_public_key` and SSH identity import both require the
default `ssh` feature.

Classic (non-post-quantum) encryption with X25519, tagged P-256, or SSH keys is
supported for interoperability today and is planned for deprecation in a future
release. Prefer post-quantum recipients for new data.

The crate forbids unsafe Rust in its own source. This does not apply to dependencies.

## Licence

[MIT](https://github.com/neotales/rs-age/blob/dev/LICENSE.md)
