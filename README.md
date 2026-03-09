# RustGuard

Lightweight antivirus engine for Windows, written entirely in Rust. Built as a real-world replacement for the security gap left by Windows 10 end-of-life.

RustGuard combines four detection engines — hash signatures, YARA rules, PE heuristic analysis, and a machine learning classifier — into a single ~12 MB binary with no runtime dependencies.

## Features

- **Multi-engine detection** — SHA-256 signature matching, YARA rule engine, PE structural heuristics, and a Random Forest ML classifier running in parallel
- **Signature database** — Memory-mapped binary format with O(log n) lookup, Ed25519-verified updates, and anti-rollback protection
- **ML classifier** — Pure Rust Random Forest (100 trees, 13 PE features) trained on 609K samples from EMBER 2018. 88% accuracy, 0.88 F1 score
- **Quarantine vault** — AES-256-GCM encrypted storage with JSON manifest and short-ID support
- **Real-time monitoring** — File system watcher with configurable debounce, auto-scans new files in watched directories
- **System tray GUI** — Native Windows tray icon with status indicators (green/yellow/red/gray), toast notifications, scan-on-demand via folder picker
- **CLI** — Full-featured command line: scan, watch, quarantine management, signature updates, ML model training
- **Installer** — Inno Setup package, per-user install (no admin required), auto-start with Windows

## Architecture

```
rustguard-core          (library — detection engine, database, quarantine, training)
rustguard-cli           (binary — command-line interface)
rustguard-tray          (binary — Windows system tray GUI)
```

### Detection Pipeline

```
File → HashDetector ──┐
     → YaraDetector ──┤
     → PeHeuristic ───┤→ ScanOrchestrator → Detection results
     → MlDetector ────┘
```

Each detector implements the `Detector` trait and runs in parallel via rayon. Results are aggregated with severity levels (Medium / High / Critical).

### Key Design Decisions

- **No async runtime** — rayon + blocking I/O keeps the binary small (~12 MB) and avoids tokio overhead
- **Zero-copy signature DB** — mmap + binary search, no deserialization at load time
- **Pure Rust ML** — no Python, no ONNX, no external ML libraries. The Random Forest is ~500 lines of Rust
- **Graceful degradation** — missing signature DB, YARA rules, or ML model won't crash the program; each detector is skipped with a warning

## Building

Requires Rust stable (tested with 1.93.0) and the `x86_64-pc-windows-gnu` toolchain with mingw-w64.

```bash
# Set up environment
export PATH="$HOME/.cargo/bin:/path/to/mingw64/bin:$PATH"
export CARGO_TARGET_DIR="C:/rustguard-build"

# Build
cargo build --release

# Run tests
cargo test
```

> **Note:** Building on Windows with MSVC may fail due to missing SDK libraries. The GNU toolchain is recommended.

## Usage

### CLI

```bash
# Scan a file or directory
rustguard scan C:\Users\me\Downloads

# Watch a directory in real-time
rustguard watch C:\Users\me\Downloads

# Quarantine management
rustguard quarantine list
rustguard quarantine restore <id>
rustguard quarantine delete <id>

# Update signatures (with Ed25519 verification)
rustguard update

# Show engine status
rustguard status

# Train a custom ML model
rustguard extract-features --dir C:\samples --output features.csv
rustguard train --input features.csv --output model.json
```

### System Tray

Run `rustguard-tray.exe` for the GUI experience:

- Green icon — protected, watching Downloads
- Yellow icon — scanning in progress
- Red icon — threat detected
- Right-click menu: Scan Now, Pause/Resume, Status, Quit

### Configuration

Edit `config/rustguard.toml` to customize:

```toml
[scan]
max_threads = 2
max_file_size = 104857600  # 100 MB

[ml]
enabled = true
model_path = "model.json"
threshold = 0.60           # higher = fewer false positives

[heuristics]
enabled = true
threshold = 75             # 50=Medium, 80=High, 120=Critical

[tray]
# watch_path = "C:\\Users\\me\\Downloads"  # auto-detects if omitted
auto_quarantine = false
```

## Creating the Installer

Requires [Inno Setup 6](https://jrsoftware.org/isdownload.php):

```bash
bash installer/build.sh
# Output: installer/output/RustGuard-Setup-0.1.0.exe
```

The installer:
- Installs to `%LOCALAPPDATA%\RustGuard` (no admin required)
- Registers auto-start with Windows
- Includes ML model, YARA rules, and production config
- Adds entry to "Add or remove programs" for clean uninstall

## Project Stats

| Metric | Value |
|--------|-------|
| Rust source files | 40 |
| Lines of code | ~7,200 |
| Tests | 83 (79 unit + 4 integration) |
| Dependencies | Optimized — no async runtime, no C bindings except yara-x |
| Release binary | ~12 MB (LTO + strip) |
| Installer | ~10 MB |

## Tech Stack

| Component | Crate |
|-----------|-------|
| PE parsing | goblin |
| YARA engine | yara-x |
| Encryption | aes-gcm |
| Signatures | ed25519-dalek |
| File watching | notify |
| CLI | clap (derive) |
| System tray | tray-icon |
| Notifications | winrt-notification |
| HTTP | ureq |
| Parallelism | rayon |

## License

MIT
