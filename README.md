# rustucate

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

```bash
# Obfuscate (writes secret.txt.rustucate next to the input)
rustucate obfuscate secret.txt -k "my key"

# Restore (strips the .rustucate extension)
rustucate deobfuscate secret.txt.rustucate -k "my key"

# Short aliases, custom output
rustucate o report.pdf -k pw -o report.hidden
rustucate d report.hidden -k pw -o report.pdf

# Pipes: '-' means stdin/stdout
cat notes.txt | rustucate o - -o - -k pw > notes.obf

# Key from a file or the environment instead of the command line
rustucate o secret.txt -K ~/.rustucate.key
RUSTUCATE_KEY=pw rustucate o secret.txt
```

Run `rustucate --help` for all options.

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
