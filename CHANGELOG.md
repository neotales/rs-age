# Changelog

All notable changes to `neotales-age` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- Reject non-contributory X25519 inputs in hybrid XWing decapsulation through `hpke` 0.15.2.

### Added

- Run all 147 official C2SP CCTV age vectors through the buffered and streaming readers.
- Add `AgeArmorReader` for incremental ASCII armor decoding with bounded memory.
- Test bidirectional interoperability in CI against checksum-pinned Go age v1.4.0, covering default PQ keys, classic X25519, ASCII armor, and scrypt passphrases.

### Changed

- Reduce allocations and copies in ASCII armor and STREAM processing, including random-access chunk reads. Stream armored file decryption and reduce SSH RSA-2048 key import overhead.
- Use VaelJS 0.0.0-alpha.15 for CI scripts. Lock dependency resolution in CI and release checks, and require warning-free rustdoc for releases.
- Exclude repository-only CI and instructions from the published package while retaining the CCTV tests and fixtures.
- Update the README with runnable streaming and passphrase examples, compatibility notes, live badges, and a licence link that works on docs.rs.

### Fixed

- Enforce the sole-recipient rule for scrypt across concrete and dynamic encryption APIs. Validate read options on the dynamic decryption path.
- Cancel and join the plugin wait timer when the operation ends, and notify only on a genuine timeout. Report missing plugin executables as `AgeError::MissingPlugin`.
- Describe header inspection as unauthenticated syntax classification and document that streaming decryption must reach EOF before the entire payload is verified.
- Prevent manual release dispatches from publishing, even when dispatched from a tag.

### Migration

- `AgeRecipient::wrap_with_labels` now returns `Vec<String>` labels instead of `Vec<&'static str>`. Update explicit type annotations and borrow labels with `String::as_str` where needed.
- `AgeReadOptions`, `ClientUi`, `HeaderInspection`, `AgeIdentity`, `AgeRecipient`, `AgeError`, and `PostQuantumStatus` are now `#[non_exhaustive]`. Use the options and UI constructors and builders, obtain `HeaderInspection` from `AgeFile::inspect`, and include `..` in struct patterns and a fallback arm in enum matches.

## [0.0.0-alpha.7] - 2026-12-10

### Security

- Updated `Cargo.lock` dependencies (`ecdsa 0.17.1`, `p521 0.14.1`, `serde`/`serde_core`/`serde_derive 1.0.230`, `neotales-x509 0.0.0-alpha.7`), clearing `RUSTSEC-2026-0662` and yanked crate advisories.

### Changed

- Updated `neotales-x509` dependency from `0.0.0-alpha.6` to `0.0.0-alpha.7`.
- Replaced Python helpers in `.github/` workflows with VaelJS (`vjs`) scripts and `.github/actions/setup-vjs`.

## [0.0.0-alpha.6] - 2026-12-08

### Changed

- Updated `neotales-x509` to `0.0.0-alpha.6`.

## [0.0.0-alpha.5] - 2026-12-08

### Security

- Updated tagged hardware recipients (`age1tag1...` / `age1tagpq1...`) to emit `p256tagv2` and `mlkem768p256tagv2` stanzas (`TagV2`, C2SP#402), hashing the full recipient encoding into the 4-byte tag to prevent correlation attacks against v1 tags, while retaining `AgeRecipient::tag` for legacy decryption.
- Sanitized control characters in plugin UI messages (`display_message`, `request_value`, `confirm`).

### Changed

- Flipped `AgeKey::generate()`, `create()`, and `new()` to generate post-quantum ML-KEM-768 + X25519 hybrid keys (`age1pq1...` / `AGE-SECRET-KEY-PQ-1...`) by default (`age v1.4.0` parity).
- Updated `AgeRecipient::labels()`, `AgeRecipient::is_post_quantum()`, and `AgeIdentity::is_post_quantum()` so `scrypt` passphrases carry the `postquantum` label.
- Updated `AgeRecipient::kind()` and `Debug` output for tagged recipients to `p256tagv2` and `mlkem768p256tagv2`.
- Enforced the 1024-stanza recipient ceiling during encryption in addition to decryption.

### Added

- Added `AgeRecipient::from_post_quantum_public_key` and `parse_post_quantum_recipients` to accept only post-quantum recipients (`age1pq1...` / `age1tagpq1...`).
- Added `AgeRecipient::tag_v2` and `AgeRecipient::tag_v2_bytes`.
- Added `AgeFile::inspect`, `AgeFile::inspect_with_options`, `HeaderInspection`, and `PostQuantumStatus`.
- Added deprecated `AgeKey::generate_x25519` and deprecation attributes on legacy classic-only encryption constructors (`X25519`, `p256tag`, `ssh-*`).

## [0.0.0-alpha.4] - 2026-12-03

### Changed

- Updated `zeroize` requirement to `1.9.2`.

## [0.0.0-alpha.3] - 2026-12-03

### Security

- Updated `curve25519-dalek` to `5.1.0` in `Cargo.lock` to address `RUSTSEC-2026-0620` (Scalar Multiplication Arithmetic Bug in AVX-512 Backend).

### Changed

- Updated `sha2` from yanked `0.11.2` to `0.11.3` in `Cargo.lock`.
- Updated `neotales-x509` dependency from `0.0.0-alpha.2` to `0.0.0-alpha.3`.

## [0.0.0-alpha.2] - 2026-11-25

### Security

- Hardened `PluginRecipient` and `PluginIdentity` to store encoded plugin strings in `Zeroizing<String>` and redact `encoding` as `"[REDACTED]"` in `fmt::Debug`.
- Added `ChildGuard` in plugin client connections so spawned plugin processes are terminated and reaped on drop across every exit path.
- Updated `plugin_response_error` to return a non-reflecting protocol error instead of echoing raw plugin response text into `AgeError`.
- Migrated from `rsa` `0.9.10` + `sad-rsa` `0.10.2` to `rsa` `0.10.0` with blinded OAEP decryption, eliminating `RUSTSEC-2023-0071` and removing the advisory ignore from `deny.toml` and `.github/workflows/audit.yml`.
- Updated `zeroize` pin from `=1.9.0` to `=1.9.1`.

### Changed

- Updated `neotales-x509` dependency from `0.0.0-alpha.1` to `0.0.0-alpha.2`.
- Updated `AgeIdentity::from_ssh_rsa_private_key` and internal RSA key types from `rsa` `0.9.10` (`RsaPrivateKey` / `RsaPublicKey`) to `rsa` `0.10.0` (`rsa::PrivateKey` / `rsa::PublicKey`).

### Fixed

- Fixed plugin stanza body parsing (`read_stanza`) to terminate the body after a short (`< 64`-character) line without consuming a following empty line, and to reject body lines longer than 64 characters.
- Added wide-prime (unbalanced) RSA private-key import compatibility across PKCS#1, PKCS#8, OpenSSH, and legacy encrypted PEM formats, backed by `tests/data/rsa-unbalanced-*` fixtures and `tests/rsa_unbalanced.rs`.

## [0.0.0-alpha.1] - 2026-11-20

### Added

- Initial standalone prerelease of `neotales-age`.
- Added native X25519 and post-quantum ML-KEM-768 + X25519 hybrid keys, encryption-only tagged P-256 and ML-KEM-768 + P-256 recipients, scrypt passphrases, and SSH Ed25519 and RSA key support (`AgeFile`, `AgeKey`, `AgeRecipient`, `AgeIdentity`).
- Added streaming STREAM encryption/decryption and strict ASCII armor (`AgeArmor`, `streaming`).
- Added age v1 plugin client/host protocol support (`Plugin`, `PluginRecipient`, `PluginIdentity`, `ClientUi`) and Bech32 helpers (`bech32`).
- Added CI (`fmt`, `clippy`, tests, doctests, `rustdoc`, MSRV `1.100`), `cargo-deny` / `cargo-audit`, and OIDC trusted-publishing release workflows.
