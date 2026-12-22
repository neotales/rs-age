# Repository notes (`neotales-age`)

Single library crate. Public exports are in `src/lib.rs`, integration tests are
in `tests/`, and fixture data is in `tests/data/`. CI and release helpers are
in `.github/`. Use Rust `1.100.0` as pinned in `rust-toolchain.toml`.

The `ssh` feature is enabled by default. Consumers can set
`default-features = false` to drop SSH/RSA/OpenSSH dependencies.

## Verification gates

- `cargo fmt --all -- --check`
- `cargo clippy --locked --all-targets --all-features -- -D warnings`
- `cargo clippy --locked --all-targets --no-default-features -- -D warnings`
- `cargo test --locked --all-targets --all-features` (includes `tests/cctv.rs`;
  run it alone with `cargo test --locked --test cctv`)
- `cargo test --locked --all-targets --no-default-features`
- `cargo test --locked --doc --all-features`
- `cargo test --locked --doc --no-default-features`
- `RUSTDOCFLAGS="-D warnings" cargo doc --locked --all-features --no-deps`
- `RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-default-features --no-deps`
- `cargo deny --locked check`
- `cargo audit`
- `cargo publish --dry-run --locked --allow-dirty` before commit, then
  `cargo publish --dry-run --locked` on the clean commit. Keep the compressed
  package below 500 KiB and retain `tests/cctv.rs` and `tests/data/cctv`.
- `cargo test --locked --test interop -- --ignored` runs `tests/interop.rs`.
  Use Go age v1.4.0 with `AGE_BIN` and `AGE_KEYGEN_BIN` or put `age` and
  `age-keygen` on `PATH`. The passphrase test also needs GNU `timeout` and
  util-linux `script`. Missing tools fail the test.
- Use VaelJS `0.0.0-alpha.28` to run
  `vjs --allow-fs .github/scripts/check-action-pins.vts`,
  `vjs --allow-all .github/scripts/check-msrv.vts`, and
  `vjs --allow-fs .github/scripts/print-package-version.vts`. Run
  `TAG=v0.2.0 vjs --allow-fs --allow-env .github/scripts/check-tag-version.vts` (exit 0)
  and `TAG=v0.2.1 vjs --allow-fs --allow-env .github/scripts/check-tag-version.vts` (exit 1).
  Run `vjs --allow-fs .github/scripts/manifest.vts` and `vjs .github/scripts/toml.vts`
  directly to check module loading. The version scripts exercise both helpers against
  the manifest.

## Crate invariants

- Keep `unsafe_code = "forbid"`.
- Keep default key generation post-quantum (ML-KEM-768 + X25519).
- Preserve all 147 official CCTV vectors and their buffered and streaming checks.
- Keep secret material redacted in `Debug` output.
