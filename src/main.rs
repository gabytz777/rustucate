//! Command-line interface for the `rustucate` file obfuscator.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
rustucate — obfuscate and restore files with a key

USAGE:
    rustucate <COMMAND> <INPUT> [OPTIONS]

COMMANDS:
    obfuscate (o)      Transform INPUT into an obfuscated file
    deobfuscate (d)    Restore an obfuscated file back to the original

ARGUMENTS:
    <INPUT>            Path to read, or '-' for standard input

OPTIONS:
    -o, --output <PATH>    Where to write ('-' for standard output).
                           Default: '<input>.rustucate' when obfuscating,
                           the name with '.rustucate' stripped when restoring.
    -k, --key <KEY>        Key as text (beware: visible in shell history)
    -K, --key-file <PATH>  Read the key from a file ('-' for standard input)
    -f, --force            Overwrite the output file if it already exists
    -h, --help             Show this help
    -V, --version          Show version

If no key option is given, the RUSTUCATE_KEY environment variable is used.

SECURITY: this is an obfuscation tool, not authenticated encryption. For
genuinely sensitive data use a vetted tool such as `age` or GPG.

EXAMPLES:
    rustucate obfuscate secret.txt -k hunter2
    rustucate deobfuscate secret.txt.rustucate -k hunter2
    cat notes.txt | rustucate o - -o - -k pw > notes.obf
";

#[derive(Clone, Copy, PartialEq)]
enum Command {
    Obfuscate,
    Deobfuscate,
}

struct Args {
    command: Command,
    input: String,
    output: Option<String>,
    key_inline: Option<String>,
    key_file: Option<String>,
    force: bool,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("rustucate: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args = match parse_args(std::env::args().skip(1))? {
        Flow::Run(args) => args,
        Flow::Exit => return Ok(()),
    };

    let key = resolve_key(&args)?;
    if key.is_empty() {
        return Err("key must not be empty".into());
    }

    let input = read_input(&args.input).map_err(|e| format!("reading input: {e}"))?;

    let output_bytes = match args.command {
        Command::Obfuscate => rustucate::obfuscate(&input, &key),
        Command::Deobfuscate => {
            rustucate::deobfuscate(&input, &key).map_err(|e| e.to_string())?
        }
    };

    let out_path = resolve_output(&args);
    write_output(out_path.as_deref(), &output_bytes, args.force)
        .map_err(|e| format!("writing output: {e}"))?;

    if let Some(path) = &out_path {
        let verb = match args.command {
            Command::Obfuscate => "Obfuscated",
            Command::Deobfuscate => "Restored",
        };
        eprintln!("{verb} {} -> {} ({} bytes)", args.input, path, output_bytes.len());
    }
    Ok(())
}

enum Flow {
    Run(Args),
    Exit,
}

fn parse_args(mut it: impl Iterator<Item = String>) -> Result<Flow, String> {
    let first = match it.next() {
        Some(a) => a,
        None => {
            print!("{USAGE}");
            return Ok(Flow::Exit);
        }
    };

    match first.as_str() {
        "-h" | "--help" => {
            print!("{USAGE}");
            return Ok(Flow::Exit);
        }
        "-V" | "--version" => {
            println!("rustucate {}", env!("CARGO_PKG_VERSION"));
            return Ok(Flow::Exit);
        }
        _ => {}
    }

    let command = match first.as_str() {
        "obfuscate" | "o" => Command::Obfuscate,
        "deobfuscate" | "deobf" | "d" => Command::Deobfuscate,
        other => {
            return Err(format!(
                "unknown command '{other}' (expected 'obfuscate' or 'deobfuscate'; see --help)"
            ))
        }
    };

    let mut input: Option<String> = None;
    let mut output = None;
    let mut key_inline = None;
    let mut key_file = None;
    let mut force = false;

    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(Flow::Exit);
            }
            "-o" | "--output" => output = Some(require_value(&mut it, &arg)?),
            "-k" | "--key" => key_inline = Some(require_value(&mut it, &arg)?),
            "-K" | "--key-file" => key_file = Some(require_value(&mut it, &arg)?),
            "-f" | "--force" => force = true,
            other if other.starts_with('-') && other != "-" => {
                return Err(format!("unknown option '{other}' (see --help)"));
            }
            _ => {
                if input.is_some() {
                    return Err(format!("unexpected extra argument '{arg}'"));
                }
                input = Some(arg);
            }
        }
    }

    let input = input.ok_or("missing INPUT argument (see --help)")?;

    if key_inline.is_some() && key_file.is_some() {
        return Err("use only one of --key and --key-file".into());
    }

    Ok(Flow::Run(Args {
        command,
        input,
        output,
        key_inline,
        key_file,
        force,
    }))
}

fn require_value(
    it: &mut impl Iterator<Item = String>,
    flag: &str,
) -> Result<String, String> {
    it.next().ok_or_else(|| format!("option '{flag}' needs a value"))
}

fn resolve_key(args: &Args) -> Result<Vec<u8>, String> {
    if let Some(k) = &args.key_inline {
        return Ok(k.clone().into_bytes());
    }
    if let Some(path) = &args.key_file {
        let bytes = read_input(path).map_err(|e| format!("reading key file: {e}"))?;
        // Trim a single trailing newline so `echo pw > key` behaves intuitively.
        return Ok(trim_trailing_newline(bytes));
    }
    if let Ok(k) = std::env::var("RUSTUCATE_KEY") {
        if !k.is_empty() {
            return Ok(k.into_bytes());
        }
    }
    Err("no key provided: pass --key, --key-file, or set RUSTUCATE_KEY".into())
}

fn trim_trailing_newline(mut bytes: Vec<u8>) -> Vec<u8> {
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    bytes
}

/// Decide the output path. `None` means standard output.
fn resolve_output(args: &Args) -> Option<String> {
    if let Some(o) = &args.output {
        return if o == "-" { None } else { Some(o.clone()) };
    }
    // No explicit output: when reading from stdin we cannot guess a filename.
    if args.input == "-" {
        return None;
    }
    Some(default_output_path(args.command, &args.input))
}

fn default_output_path(command: Command, input: &str) -> String {
    const EXT: &str = "rustucate";
    match command {
        Command::Obfuscate => format!("{input}.{EXT}"),
        Command::Deobfuscate => {
            let path = Path::new(input);
            if path.extension().and_then(|e| e.to_str()) == Some(EXT) {
                path.with_extension("").to_string_lossy().into_owned()
            } else {
                format!("{input}.plain")
            }
        }
    }
}

fn read_input(path: &str) -> io::Result<Vec<u8>> {
    if path == "-" {
        let mut buf = Vec::new();
        io::stdin().lock().read_to_end(&mut buf)?;
        Ok(buf)
    } else {
        std::fs::read(path)
    }
}

fn write_output(path: Option<&str>, bytes: &[u8], force: bool) -> io::Result<()> {
    match path {
        None => {
            io::stdout().lock().write_all(bytes)?;
            io::stdout().lock().flush()
        }
        Some(p) => {
            let target = PathBuf::from(p);
            if target.exists() && !force {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("'{p}' already exists (use --force to overwrite)"),
                ));
            }
            std::fs::write(&target, bytes)
        }
    }
}
