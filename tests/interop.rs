//! Bidirectional interoperability with Go age v1.4.0.
//!
//! CI runs these ignored tests in the pinned Linux interop job. To run locally,
//! install Go age v1.4.0 (`age` and `age-keygen`) and provide GNU `timeout` and
//! util-linux `script` for the passphrase prompts:
//!
//! ```text
//! AGE_BIN=/path/to/age AGE_KEYGEN_BIN=/path/to/age-keygen \
//!   cargo test --locked --test interop -- --ignored
//! ```
//!
//! The defaults are `age` and `age-keygen` on PATH. Missing tools fail the tests.

use neotales_age::{AgeFile, AgeIdentity, AgeKey, AgeRecipient};
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

const PLAINTEXT: &[u8] = b"neotales-age and Go age interop\n";
const PASSPHRASE: &str = "public interop test passphrase";

fn binary(variable: &str, default: &str) -> PathBuf {
    std::env::var_os(variable).map_or_else(|| PathBuf::from(default), PathBuf::from)
}

fn age() -> Command {
    Command::new(binary("AGE_BIN", "age"))
}

fn keygen() -> Command {
    Command::new(binary("AGE_KEYGEN_BIN", "age-keygen"))
}

/// Keeps each test's generated identity files separate and cleans up on unwind.
struct Scratch(PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "neotales-age-interop-{}-{test}",
            std::process::id()
        ));
        let mut builder = fs::DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).expect("create interop directory");
        Self(path)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(command: &mut Command, operation: &str) -> Vec<u8> {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("could not start {operation}: {:?}", error.kind()));
    assert!(
        output.status.success(),
        "{operation} failed ({})",
        output.status
    );
    output.stdout
}

#[allow(deprecated)] // The classic key generator is needed for the compatibility test.
fn key_interop(case: &str, pq: bool, armor: bool) {
    let scratch = Scratch::new(case);
    let public_prefix = if pq { "age1pq1" } else { "age1" };
    let private_prefix = if pq {
        "AGE-SECRET-KEY-PQ-1"
    } else {
        "AGE-SECRET-KEY-1"
    };

    let key = if pq {
        AgeKey::generate()
    } else {
        AgeKey::generate_x25519()
    }
    .expect("generate Rust key");
    assert!(key.public_key.starts_with(public_prefix));
    assert!(key.private_key.starts_with(private_prefix));
    let identity = scratch.file("rust-identity.txt");
    fs::write(&identity, format!("{}\n", key.private_key)).expect("write Rust identity");
    let recipient = AgeRecipient::from_public_key(&key.public_key).expect("Rust recipient");

    let ciphertext = if armor {
        AgeFile::encrypt_armored(PLAINTEXT, &[recipient])
            .expect("encrypt Rust armor")
            .into_bytes()
    } else {
        AgeFile::encrypt(PLAINTEXT, &[recipient]).expect("encrypt Rust binary")
    };
    let container = scratch.file("rust.age");
    fs::write(&container, ciphertext).expect("write Rust ciphertext");
    assert_eq!(
        run(
            age().args(["-d", "-i"]).arg(identity).arg(container),
            "Go age decryption",
        ),
        PLAINTEXT
    );

    let identity_file = scratch.file("go-identity.txt");
    let mut generate = keygen();
    if !pq {
        generate.arg("-pq=false");
    }
    run(
        generate.arg("-o").arg(&identity_file),
        "Go age key generation",
    );
    let recipient = run(
        keygen().arg("-y").arg(&identity_file),
        "Go age identity conversion",
    );
    let recipient = std::str::from_utf8(&recipient).expect("Go recipient text");
    assert!(recipient.starts_with(public_prefix));
    let key = fs::read_to_string(identity_file).expect("read Go identity");
    let key = key
        .lines()
        .find(|line| line.starts_with(private_prefix))
        .expect("Go identity has the expected prefix");
    let identity = AgeIdentity::from_private_key(key).expect("parse Go identity");

    let input = scratch.file("plaintext.txt");
    fs::write(&input, PLAINTEXT).expect("write plaintext");
    let mut command = age();
    if armor {
        command.arg("-a");
    }
    let ciphertext = run(
        command.arg("-r").arg(recipient.trim()).arg(input),
        "Go age encryption",
    );
    let decrypted = if armor {
        let text = std::str::from_utf8(&ciphertext).expect("Go armor text");
        AgeFile::decrypt_armored(text, &[identity])
    } else {
        AgeFile::decrypt(&ciphertext, &[identity])
    }
    .expect("Rust decryption");
    assert_eq!(decrypted, PLAINTEXT);
}

#[test]
#[ignore = "requires Go age v1.4.0; run in the interop lane"]
fn default_pq_keys_interoperate_in_both_directions() {
    key_interop("pq", true, false);
}

#[test]
#[ignore = "requires Go age v1.4.0; run in the interop lane"]
fn classic_x25519_keys_interoperate_in_both_directions() {
    key_interop("x25519", false, false);
}

#[test]
#[ignore = "requires Go age v1.4.0; run in the interop lane"]
fn ascii_armor_interoperates_in_both_directions() {
    key_interop("armor", true, true);
}

/// Go age reads passphrases from a terminal. Wait for each prompt before
/// replying through a PTY, and keep the binary input and output off the PTY.
fn run_passphrase(scratch: &Scratch, mode: &str, prompts: &[&str]) -> Vec<u8> {
    let input = scratch.file("passphrase-input");
    let output = scratch.file("passphrase-output");
    let mut child = Command::new("timeout")
        .args([
            "--kill-after=5s",
            "90s",
            "script",
            "--quiet",
            "--return",
            "--echo",
            "never",
            "--command",
            r#"exec "$AGE_BIN" "$AGE_MODE" -o "$AGE_OUTPUT" "$AGE_INPUT""#,
            "/dev/null",
        ])
        .env("SHELL", "sh")
        .env("AGE_BIN", binary("AGE_BIN", "age"))
        .env("AGE_MODE", mode)
        .env("AGE_INPUT", input)
        .env("AGE_OUTPUT", &output)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start Go age in a PTY (requires GNU timeout and util-linux script)");

    let mut input = child.stdin.take().expect("PTY input");
    let mut terminal = BufReader::new(child.stdout.take().expect("PTY output"));
    let exchange = (|| {
        let mut text = Vec::new();
        for prompt in prompts {
            loop {
                text.clear();
                if terminal.read_until(b':', &mut text)? == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                if text.ends_with(prompt.as_bytes()) {
                    break;
                }
            }
            writeln!(input, "{PASSPHRASE}")?;
        }
        Ok(())
    })();
    drop(input);
    io::copy(&mut terminal, &mut io::sink()).expect("drain PTY output");
    let status = child.wait().expect("wait for Go age");
    assert!(
        status.success(),
        "Go age passphrase mode {mode} failed ({status})"
    );
    exchange.expect("complete Go age prompt exchange");
    fs::read(output).expect("read Go age output")
}

#[test]
#[ignore = "requires Go age v1.4.0 and a PTY; run in the interop lane"]
fn scrypt_passphrases_interoperate_in_both_directions() {
    let rust = Scratch::new("rust-scrypt");
    let recipient = AgeRecipient::from_passphrase(PASSPHRASE, 10).expect("scrypt recipient");
    let ciphertext = AgeFile::encrypt(PLAINTEXT, &[recipient]).expect("Rust scrypt encryption");
    fs::write(rust.file("passphrase-input"), ciphertext).expect("write Rust ciphertext");
    assert_eq!(
        run_passphrase(&rust, "-d", &["Enter passphrase:"]),
        PLAINTEXT
    );

    let go = Scratch::new("go-scrypt");
    fs::write(go.file("passphrase-input"), PLAINTEXT).expect("write plaintext");
    let ciphertext = run_passphrase(
        &go,
        "-p",
        &[
            "Enter passphrase (leave empty to autogenerate a secure one):",
            "Confirm passphrase:",
        ],
    );
    let identity = AgeIdentity::from_passphrase(PASSPHRASE).expect("scrypt identity");
    assert_eq!(
        AgeFile::decrypt(&ciphertext, &[identity]).expect("Rust scrypt decryption"),
        PLAINTEXT
    );
}
