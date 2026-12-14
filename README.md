# rustucate

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Made with Rust](https://img.shields.io/badge/Made%20with-Rust-orange?logo=rust)](https://www.rust-lang.org/)
![Status: unmaintained](https://img.shields.io/badge/status-unmaintained-red)
![Version 0.1.0](https://img.shields.io/badge/version-0.1.0-lightgrey)

> [!WARNING]
> **This was a test project and may not be maintained at all.** It is provided
> as-is, with no promise of fixes, updates, or support. Don't rely on it for
> anything important — and see the [Security](#security) note below: this is
> obfuscation, not real encryption.

A small, **dependency-free** file obfuscator written in Rust. It transforms a
file's bytes with a keystream derived from a key, and reverses the transform
exactly when given the same key.

```
secret.txt  ──obfuscate(key)──▶  secret.txt.rustucate  ──deobfuscate(key)──▶  secret.txt
```

## Install

```bash
./install.sh
```

This builds in release mode and installs the `rustucate` command to
`~/.cargo/bin` (via `cargo install`). Re-run it any time to update. If that
directory isn't on your `PATH`, the script tells you the line to add. Run it
again whenever you change the source to reinstall.

## Build (without installing)

```bash
cargo build --release
# binary at target/release/rustucate
```

## Usage

```text
rustucate <obfuscate|deobfuscate> <INPUT> [options]
```

`obfuscate` has the alias `o`, `deobfuscate` has `d`. Run `rustucate --help`
for the full option list and `rustucate --version` for the version.

### Basics

```bash
# Obfuscate a file (writes secret.txt.rustucate next to the input)
rustucate obfuscate secret.txt -k "my key"

# Restore it (strips the .rustucate extension -> secret.txt)
rustucate deobfuscate secret.txt.rustucate -k "my key"

# Same thing with the short aliases
rustucate o secret.txt -k "my key"
rustucate d secret.txt.rustucate -k "my key"
```

### Choosing where output goes

```bash
# -o / --output sets an explicit destination
rustucate o report.pdf -k pw -o report.hidden
rustucate d report.hidden -k pw -o report.pdf

# rustucate refuses to overwrite an existing file unless you pass --force
rustucate o report.pdf -k pw -o report.hidden --force
```

### Providing the key

```bash
# Inline (convenient, but visible in shell history and the process list)
rustucate o secret.txt -k "my key"

# From a file (a single trailing newline is trimmed)
rustucate o secret.txt -K ~/.rustucate.key

# From the environment
RUSTUCATE_KEY="my key" rustucate o secret.txt
```

### Pipes and composition

`-` as the input or output means standard input / standard output, so
rustucate drops straight into shell pipelines.

```bash
# Obfuscate a stream to a file
cat notes.txt | rustucate o - -o notes.obf -k pw

# Obfuscate a whole directory via tar, then restore it
tar czf - project/ | rustucate o - -o project.tar.gz.rustucate -k pw
rustucate d project.tar.gz.rustucate -o - -k pw | tar xzf -

# Pure stdin -> stdout round-trip
echo "hi" | rustucate o - -o - -k pw | rustucate d - -o - -k pw
```

## How it works

Each obfuscated file is a self-describing container:

| field       | size | notes                                            |
|-------------|------|--------------------------------------------------|
| magic       | 8    | `RUSTUCAT`                                        |
| version     | 1    | format version                                    |
| salt        | 16   | random per file (from `/dev/urandom` when present)|
| key check   | 8    | detects a wrong key or a damaged header           |
| payload     | …    | file bytes XORed with the keystream               |

The key and the per-file salt are folded together (FNV-1a plus a fixed number
of mixing rounds) to seed an [`xoshiro256**`] generator; its output is the
keystream. Because the salt is random, obfuscating the same file twice produces
different output, yet both restore to the original.

[`xoshiro256**`]: https://prng.di.unimi.it/

## Security

This is an **obfuscation** tool, not authenticated encryption. The key check
catches a wrong key, but the format does **not** detect tampering of the
payload, the key stretching is light, and `xoshiro256**` is not a cryptographic
CSPRNG. For genuinely sensitive data, use a vetted tool such as
[`age`](https://github.com/FiloSottile/age) or GPG.

## Tests

```bash
cargo test
```

Unit tests cover the cipher and container format; integration tests in
`tests/cli.rs` drive the compiled binary over real files, pipes, wrong keys,
and overwrite protection.

## License

GNU General Public License v3.0 only. See [LICENSE](LICENSE).
