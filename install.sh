#!/usr/bin/env sh
# Build and install the `rustucate` command.
#
# Usage:
#   ./install.sh            # build in release mode and install to ~/.cargo/bin
#
# Honors cargo's own CARGO_INSTALL_ROOT / CARGO_HOME if you set them.
set -eu

# Resolve the directory containing this script (the repo root), so the script
# works no matter where it is invoked from.
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

if ! command -v cargo >/dev/null 2>&1; then
    echo "error: 'cargo' was not found on your PATH." >&2
    echo "       Install the Rust toolchain from https://rustup.rs and re-run." >&2
    exit 1
fi

echo "Building and installing rustucate from $SCRIPT_DIR ..."
# --force so re-running the script updates an existing install.
cargo install --path "$SCRIPT_DIR" --force

# Work out where cargo placed the binary.
if [ -n "${CARGO_INSTALL_ROOT:-}" ]; then
    BIN_DIR="$CARGO_INSTALL_ROOT/bin"
else
    BIN_DIR="${CARGO_HOME:-$HOME/.cargo}/bin"
fi

echo
echo "Installed: $BIN_DIR/rustucate"

# Warn if the install directory is not on PATH.
case ":${PATH:-}:" in
    *":${BIN_DIR}:"*)
        echo "Done. Try: rustucate --help"
        ;;
    *)
        echo
        echo "note: $BIN_DIR is not on your PATH."
        echo "Add this to your shell profile (e.g. ~/.bashrc), then open a new shell:"
        echo "    export PATH=\"$BIN_DIR:\$PATH\""
        ;;
esac
