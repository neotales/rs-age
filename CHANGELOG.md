# Changelog

All notable changes to `neotales-age` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-21

### Added

- Add `AgeArmorWriter` for streaming strict 64-column ASCII armor encoding with internal 64 KiB buffering and zero per-line heap allocations.
- Add `AgeFile::decrypt_file_with_options`, `AgeFile::inspect_file`, and `AgeFile::inspect_file_with_options` for bounded file decryption and non-buffering header inspection on disk.

### Security

- Implement `Drop` for `AgeKey` to zeroize `private_key` on drop.
- Wrap `AgeEncryptWriter`'s internal plaintext buffer in `Zeroizing<Vec<u8>>` and replace `.fill(0)` wipes with `zeroize::Zeroize::zeroize` across streaming readers and writers.
- Use constant-time `SharedSecret::was_contributory()` in `x25519_shared`.
- Construct STREAM chunk nonces directly in `build_chunk_nonce` without mutating a hard-coded zero array.
- Close the temporary output file handle before renaming in `AgeFile::encrypt_file` for Windows compatibility.

### Changed

- Optimize one-shot `AgeFile::encrypt` / `AgeFile::encrypt_with_recipients` to pre-size exact output capacity and encrypt chunks in place without intermediate copies.
- Batch multi-line reads in `AgeArmorReader`, size `AgeDecryptReader`'s buffer to a full STREAM chunk, reuse a scratch buffer in `AgeDecryptReaderAt::load_chunk`, stream armored headers in `AgeFile::inspect_with_options`, avoid per-line allocations in header parsing, and use an O(1) lookup table for Bech32 decoding.
- Upgrade `neotales-x509` to `0.2`, widen `base64` to `>=0.22, <0.24`, relax non-security patch floors, update `hpke` to `0.15.3`, and drop unused `chacha20poly1305` `reduced-round` feature.
- Upgrade VaelJS to `0.0.0-alpha.28` in CI and local scripts, switch CI to `mbx` + `mold`, and add CodeQL, Dependabot, and cross-OS Forge evaluation workflows.

## [0.1.0] - 2026-12-12

### Security

- Reject non-contributory X25519 inputs in hybrid decapsulation with `XWingRejectNonContrib` from `hpke` 0.15.2 or later.

### Added

- Run all 147 official C2SP CCTV age vectors through both the buffered and streaming readers, with and without `ssh`.
- Add `AgeArmorReader` for incremental ASCII armor decoding with bounded memory.
- Test bidirectional interoperability in CI against checksum-pinned Go age v1.4.0, covering default PQ keys, classic X25519, ASCII armor, and scrypt passphrases.
- Add the default-enabled `ssh` feature. Use `default-features = false` to omit SSH/RSA/OpenSSH dependencies. CI and release checks cover both configurations. The SSH build uses only the `openssh-bcrypt` feature of `neotales-x509` 0.1.0.
- Add `SshRsaPublicKey::to_public_key()` to export a canonical `ssh-rsa <base64>` line and re-export `Zeroizing` at the crate root for secret buffers.

### Changed

- Reduce allocations and copies in ASCII armor and STREAM processing, including random-access chunk reads. Stream armored file decryption, preallocate one-shot decryption output without growing it for the EOF check, and reduce SSH RSA-2048 key import overhead.
- Use VaelJS 0.0.0-alpha.15 for CI scripts. Lock dependency resolution in CI and release checks, and require warning-free rustdoc for releases.
- Exclude repository-only CI and instructions from the published package while retaining the CCTV tests and fixtures.
- Update the README with runnable streaming and passphrase examples, compatibility notes, live badges, and a licence link that works on docs.rs.
- Remove compiler deprecation warnings from classic-only encryption constructors. Classic encryption remains supported for interoperability today and is planned for deprecation in a future release. Prefer post-quantum recipients for new data; `AgeKey::generate()` still defaults to ML-KEM-768 + X25519.

### Fixed

- Enforce the sole-recipient rule for scrypt across concrete and dynamic encryption APIs. Validate read options on the dynamic decryption path.
- Cancel and join the plugin wait timer when the operation ends, and notify only on a genuine timeout. Report missing plugin executables as `AgeError::MissingPlugin`.
- Keep `AgeDecryptReaderAt` retryable after transient source errors (`Interrupted`, `WouldBlock`, and `TimedOut`). Terminal chunk failures, including authentication errors, still latch.
- Describe header inspection as unauthenticated syntax classification and document that streaming decryption must reach EOF before the entire payload is verified.
- Prevent manual release dispatches from publishing, even when dispatched from a tag.

### Breaking changes and migration

This release breaks Rust API compatibility with `0.0.0-alpha.7`. Classic encryption constructors remain available for interoperability (Q1), identities and recipients are opaque (Q2), SSH remains enabled by default but can be opted out (Q3), and redundant alpha aliases have been removed (Q4).

- `AgeRecipient::wrap_with_labels` now returns `Vec<String>` labels instead of `Vec<&'static str>`. Update explicit type annotations and borrow labels with `String::as_str` where needed.
- `AgeReadOptions`, `ClientUi`, `HeaderInspection`, `AgeError`, and `PostQuantumStatus` are now `#[non_exhaustive]`. Use the options and UI constructors and builders, obtain `HeaderInspection` from `AgeFile::inspect`, and include `..` in struct patterns and a fallback arm in enum matches.
- `AgeIdentity` and `AgeRecipient` are opaque structs. Replace enum construction with the corresponding `from_*` constructors; replace variant matching with `kind()` or the relevant `is_*()` accessor. Use `recipient()`, `to_private_key()`, `to_public_key()`, `hybrid_public_key_bytes()`, or `tagged_public_key_bytes()` when exporting key material instead of reading variant fields. RSA and HPKE implementation types are no longer exposed.
- Replace `AgeIdentity::from_ssh_rsa_private_key` with `from_ssh_private_key` for PEM, `from_ssh_private_key_bytes` for OpenSSH PEM bytes, or `from_encrypted_ssh_private_key` for passphrase-protected SSH keys. Replace `SshRsaPublicKey::key()` and `SshRsaKey::export_public_key` when exporting parsed keys with `SshRsaPublicKey::to_public_key()`.
- Without `ssh`, SSH types, constructors, and `AgeError::PassphraseMissing` are unavailable. The generic key and key-list parsers report `AgeError::Unsupported` for SSH inputs. Header inspection continues to classify SSH stanzas syntactically.
- Replace `AgeException` with `AgeError` (the `Error` and `Result` aliases remain).
- Replace `AgeKey::create` and `AgeKey::new` with `AgeKey::generate`; replace `AgeKey::generate_pq` and `AgeKey::generate_post_quantum` with `AgeKey::generate_hybrid`. Replace `generate_pq_identity` and `generate_post_quantum_identity` with `generate_hybrid_identity`.
- Replace `AgeIdentity::from_secret_key` with `from_private_key`. On both `AgeIdentity` and `AgeRecipient`, replace `from_x25519` with `from_x25519_bytes`.
- On `AgeRecipient`, replace `from_tag_public_key` with `from_tagged_public_key` and `from_tag_public_key_bytes` with `from_tagged_public_key_bytes`.
- On `AgeRecipient`, replace `from_tagged_p256_public_key` with `from_p256_tag_public_key`, and replace `from_p256_tag` and `from_tagged_p256_public_key_bytes` with `from_p256_tag_public_key_bytes`.
- On `AgeRecipient`, replace `from_mlkem768p256tag_public_key` with `from_tagged_hybrid_public_key`, replace `from_mlkem768p256_tag` and `from_mlkem768p256tag_public_key_bytes` with `from_tagged_hybrid_public_key_bytes`, and replace `is_mlkem768_p256_tag` with `is_tagged_hybrid`.
- On `AgeRecipient`, replace `from_passphrase_with_work_factor` with `from_passphrase`. Replace `from_ssh_rsa_public_key` with `from_ssh_public_key`, or use `SshRsaKey::parse_public_key` followed by `AgeRecipient::from_ssh_rsa_key` for RSA-only input.
- On `AgeEncryptWriter` and `AgeEncryptReader`, replace `with_recipients` with `new`, and `from_key` and `new_with_payload_key` with `from_payload_key`. Replace `AgeEncryptWriter::close` with `finish`.
- On `AgeDecryptReader`, replace `from_key(input, key)` with `from_payload_key(input, key)` for default limits. Replace both `from_payload_key(input, key, options)` and `new_with_payload_key(input, key, options)` with `from_payload_key_with_options(input, key, options)` for explicit limits.
- Replace `AgeReaderAt` with `AgeDecryptReaderAt`. On `AgeDecryptReaderAt`, replace `new_with_payload_key` with `from_payload_key`, `plaintext_len` and `plaintext_length` with `plaintext_size`, and `len` with `plaintext_size_usize`.
- On `AgeFile`, replace `encrypt_reader_stream` and `decrypt_reader_stream` with `encrypt_stream_reader` and `decrypt_stream_reader`, respectively.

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
