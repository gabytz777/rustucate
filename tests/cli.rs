//! End-to-end tests that drive the compiled `rustucate` binary over real files.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// Path to the binary built by cargo for this test run.
fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_rustucate")
}

/// A unique temp path under the system temp dir, cleaned up on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("rustucate-test-{pid}-{tag}-{n}"));
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn file_roundtrip_via_cli() {
    let dir = TempDir::new("roundtrip");
    let input = dir.path("notes.txt");
    let obf = dir.path("notes.txt.rustucate");
    let restored = dir.path("restored.txt");

    let original = b"Meet me at the old mill. Bring the documents.\n\x00\x01\x02binary too";
    std::fs::write(&input, original).unwrap();

    let out = Command::new(bin())
        .args(["obfuscate", input.to_str().unwrap(), "-k", "pw-123"])
        .output()
        .unwrap();
    assert!(out.status.success(), "obfuscate failed: {out:?}");
    assert!(obf.exists(), "expected default output file to be created");

    // The obfuscated file must not contain the plaintext.
    let obf_bytes = std::fs::read(&obf).unwrap();
    assert!(!contains(&obf_bytes, b"old mill"));
    assert_eq!(&obf_bytes[0..8], b"RUSTUCAT");

    let out = Command::new(bin())
        .args([
            "deobfuscate",
            obf.to_str().unwrap(),
            "-k",
            "pw-123",
            "-o",
            restored.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "deobfuscate failed: {out:?}");

    assert_eq!(std::fs::read(&restored).unwrap(), original);
}

#[test]
fn wrong_key_fails() {
    let dir = TempDir::new("wrongkey");
    let input = dir.path("in.bin");
    let obf = dir.path("in.bin.rustucate");
    std::fs::write(&input, b"secret payload").unwrap();

    Command::new(bin())
        .args(["o", input.to_str().unwrap(), "-k", "right"])
        .status()
        .unwrap();

    let out = Command::new(bin())
        .args(["d", obf.to_str().unwrap(), "-k", "wrong", "-o", "-"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "wrong key should fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("wrong key"), "stderr was: {stderr}");
}

#[test]
fn stdin_stdout_pipe() {
    let secret = b"piped secret content";

    // Obfuscate from stdin to stdout.
    let mut child = Command::new(bin())
        .args(["o", "-", "-o", "-", "-k", "pipe-key"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(secret).unwrap();
    let obf = child.wait_with_output().unwrap();
    assert!(obf.status.success());
    assert_eq!(&obf.stdout[0..8], b"RUSTUCAT");

    // Deobfuscate from stdin to stdout.
    let mut child = Command::new(bin())
        .args(["d", "-", "-o", "-", "-k", "pipe-key"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&obf.stdout).unwrap();
    let restored = child.wait_with_output().unwrap();
    assert!(restored.status.success());
    assert_eq!(restored.stdout, secret);
}

#[test]
fn refuses_to_overwrite_without_force() {
    let dir = TempDir::new("overwrite");
    let input = dir.path("a.txt");
    let obf = dir.path("a.txt.rustucate");
    std::fs::write(&input, b"data").unwrap();
    std::fs::write(&obf, b"pre-existing").unwrap();

    let out = Command::new(bin())
        .args(["o", input.to_str().unwrap(), "-k", "k"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));

    // With --force it succeeds.
    let out = Command::new(bin())
        .args(["o", input.to_str().unwrap(), "-k", "k", "--force"])
        .output()
        .unwrap();
    assert!(out.status.success());
}

#[test]
fn key_from_env() {
    let dir = TempDir::new("env");
    let input = dir.path("e.txt");
    std::fs::write(&input, b"env keyed").unwrap();

    let out = Command::new(bin())
        .args(["o", input.to_str().unwrap(), "-o", "-"])
        .env("RUSTUCATE_KEY", "from-env")
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(&out.stdout[0..8], b"RUSTUCAT");
}

#[test]
fn missing_key_errors() {
    let dir = TempDir::new("nokey");
    let input = dir.path("n.txt");
    std::fs::write(&input, b"x").unwrap();

    let out = Command::new(bin())
        .args(["o", input.to_str().unwrap(), "-o", "-"])
        .env_remove("RUSTUCATE_KEY")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no key"));
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}
