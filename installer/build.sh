#!/bin/bash
# Build RustGuard release binaries and create the Inno Setup installer.
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

export PATH="/c/Users/gran_/.cargo/bin:/c/Users/gran_/mingw64/bin:$PATH"
export CARGO_TARGET_DIR="C:/rg-build2"

cd "$PROJECT_DIR"

# Verify model.json exists (required for installer)
if [ ! -f "model.json" ]; then
    echo "ERROR: model.json not found in project root. Train a model first."
    exit 1
fi

# 1. Build release binaries
echo "Building release binaries..."
cargo build --release -p rustguard-tray -p rustguard-cli

echo "rustguard-tray.exe: $(du -h "$CARGO_TARGET_DIR/release/rustguard-tray.exe" | cut -f1)"
echo "rustguard.exe:      $(du -h "$CARGO_TARGET_DIR/release/rustguard.exe" | cut -f1)"

# 2. Run Inno Setup compiler
ISCC="/c/Program Files (x86)/Inno Setup 6/ISCC.exe"
if [ ! -f "$ISCC" ]; then
    echo "ERROR: Inno Setup 6 not found at $ISCC"
    exit 1
fi

echo "Compiling installer..."
"$ISCC" \
    "/DSourceDir=$(cygpath -w "$PROJECT_DIR")" \
    "/DBuildDir=C:\rg-build2" \
    "$(cygpath -w "$PROJECT_DIR/installer/rustguard.iss")"

echo ""
echo "Installer created: installer/output/RustGuard-Setup-0.1.0.exe"
ls -lh "$PROJECT_DIR/installer/output/RustGuard-Setup-0.1.0.exe"
