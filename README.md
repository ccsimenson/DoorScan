# DoorScan

**DoorScan** (`org.doorscan.DoorScan`) is a trust-first, strictly read-only Linux software auditor and lightweight KDE Plasma "Discover"-style update/install manager.

It inspects incoming software archives, pending APT upgrades, and Flatpak updates **before anything is unpacked or executed**—surfacing provenance, maintainer/install script behavior, persistence hooks, native binary deltas, Flatpak sandbox permission changes, and hidden/high-entropy Electron `.asar` payloads.

![DoorScan Inbox / Triage Dashboard](docs/inbox-dashboard.png)

---

## Key Features

### 1. Strictly Read-Only Multi-Format Inspection
DoorScan never extracts untrusted archives to system paths and never runs installer scripts or `--appimage-extract` during inspection.

| Format | How DoorScan Inspects It | What Gets Audited |
|---|---|---|
| **`.deb`** | `dpkg-deb --fsys-tarfile` + `dpkg-deb --ctrl-tarfile` pipes | Control metadata, `preinst`/`postinst`/`prerm`/`postrm` scripts, APT repo & keyring provenance, persistence paths, SUID/SGID, ELF binaries, Electron `.asar` |
| **`.AppImage`** | Reads ELF header to locate embedded SquashFS v4 (`hsqs`) offset and inspects via `unsquashfs -o <offset> -lls/-cat` (**never executes the AppImage**) | `AppRun` script, `.desktop` metadata, embedded `.asar` archives, native `.node`/ELF binaries, high-entropy opaque blobs |
| **`.tar.gz` / `.tar.xz` / `.tar.zst` / `.tar.bz2` / `.tar`** | Streaming `tarfile` (+ `zstd -dc` / `zstandard`) | Path traversal (`../`), SUID/SGID, persistence hooks, native binaries, `.asar` archives, high-entropy blobs |
| **`.zip`** | Python stdlib `zipfile` (in-memory stream) | Path traversal, Unix mode/SUID bits, embedded `.sh`/`.run` scripts, native binaries, `.asar` archives, opaque blobs |
| **`.sh` / `.run`** | Static shell script analysis + Makeself / `__ARCHIVE_BELOW__` split | Risky shell commands (`curl\|sh`, `sources.list.d`, `chmod +s`, `systemctl enable`, `sudoers`), standalone ELF `.run` symbol scans, embedded gzip/xz/bzip2 tarballs, high-entropy trailing blobs |
| **APT Updates** | `apt list --upgradable`, `apt-cache policy`, `.list` & DEB822 `.sources` + `Signed-By` keyrings | Separates Official Distro vs. Third-Party repos; stages `.deb` files unprivileged (`apt-get download`) for full audit before upgrade |
| **Flatpak Updates** | `flatpak remote-ls --updates`, `flatpak info --show-permissions` | Audits sandbox escapes (`--filesystem=host`, `--socket=system-bus`, `--device=all`, portal/D-Bus talks) and diffs permission changes |

### 2. Electron `.asar` & High-Entropy Payload Detection
Built to surface opaque/encrypted payloads and telemetry anomalies (Umber Finch class) without extracting or decompiling bundles:
- Streams Chromium Pickle JSON headers directly out of `.deb`/`.AppImage`/`.tar.*`/`.zip` archives.
- Rolls up noisy re-hashed JS/CSS/V8 bytecode chunks (`index.chunk-*.js`, `*.jsc`) cleanly while diffing non-hashed entrypoints and native modules.
- Deterministic scoring rules (`LOW` `< 20`, `MEDIUM` `20–44`, `HIGH` `45–74`, `CRITICAL` `>= 75`):
  - **Opaque & Encrypted Payloads**: `ASAR-ENC-001`, `ASAR-ENC-002` (co-occurring `AES-GCM`/`createDecipheriv`/`WebAssembly.instantiate`), `ASAR-WASM-001`, `ASAR-UNP-001`.
  - **Native Addons & Integrity**: `ASAR-NAT-001`, `ASAR-NAT-002` (size jump or suspicious exported symbols), `ASAR-HASH-001` (header `integrity` removal).
  - **Telemetry & Anti-Analysis**: `JS-FP-001`, `JS-ANTI-001`, `JS-TLS-001`, `JS-INPUT-001`, `JS-ENV-001`.
  - **Compound Floors**: `COMP-001` (high-entropy payload on a minor/patch update), `COMP-002` (native addon anomaly paired with JS fingerprinting/anti-analysis).

### 3. Native PyQt6 Desktop UI & Background Watcher
- **Inbox / Triage Dashboard**: Status bar (watcher health, pending APT updates, unscanned Downloads, flagged count), compact drag-and-drop manual scan bar, pinned `HIGH`/`CRITICAL` alerts with plain-English explanations and `Mark Reviewed` dismissal, actionable Waiting Queue with live `dpkg-query` install status, and Recent Audits.
- **Downloads, Pending Updates (APT + Flatpak), Compare / Diff, History, and Watcher Status views**: All archive inspection and diffing run off the UI thread via `QThreadPool`.
- **Explicit User-Confirmed Actions**: Approve & Install `.deb` (via `pkexec apt-get install`), Refresh APT Lists (`pkexec apt-get update`), Upgrade/Hold/Unhold APT packages, Update Flatpaks, or Quarantine rejected archives to `~/.local/share/doorscan/rejected/`.
- **Local SQLite History (WAL mode)**: Remembers inspected versions in `~/.local/share/doorscan/history.db` and auto-diffs new arrivals against the last seen snapshot of the same format.
- **Pure-Python Linux `inotify` Watcher**: Monitors `~/Downloads`, `~/Downloads/deb_files`, and `~/Downloads/gz_files` (with debounce and per-file error resilience) and sends `notify-send` desktop alerts.
- **Warn-Only APT Hook**: Optional `DPkg::Pre-Install-Pkgs` Version 2 hook template (`packaging/apt/`) that logs risk summaries without ever blocking unattended upgrades or non-TTY runs.

---

## Requirements

- **OS**: Debian / Ubuntu-based Linux (tested on Ubuntu 24.04 LTS + KDE Plasma)
- **Stage 1 (CLI + Engine + Watcher)**: Python 3.11+ standard library (zero pip dependencies), `dpkg-deb`, `dpkg-query`, `apt`, `notify-send`
- **Optional System Tools**: `unsquashfs` (`squashfs-tools`, for read-only `.AppImage` inspection), `zstd` (for `.tar.zst`), `flatpak` (for Flatpak auditing), `pkexec` (for explicit install/upgrade actions)
- **Stage 2 (Desktop GUI)**: System `python3-pyqt6` (PyQt6 6.4+; tested with PyQt6 6.6.1 on Ubuntu 24.04)

```bash
sudo apt install python3-pyqt6 squashfs-tools zstd libnotify-bin
```

---

## Installation (Per-User, No `sudo` Required)

Clone the repository and run the idempotent per-user installer:

```bash
git clone https://github.com/ccsimenson/DoorScan.git
cd DoorScan
./packaging/install-user.sh
```

This installs:
- `~/.local/bin/doorscan` and `~/.local/bin/doorscan-gui`
- `~/.local/share/applications/org.doorscan.DoorScan.desktop` (KDE Application Launcher entry)
- KDE Plasma 5 & 6 Dolphin right-click **"Scan with DoorScan"** service menu
- `~/.config/systemd/user/doorscan-watcher.service`

Enable and start the background Downloads watcher:

```bash
systemctl --user daemon-reload
systemctl --user enable --now doorscan-watcher.service
```

---

## CLI Quick Reference

```bash
# Inspect any supported file (auto-diffs against previous version in history.db)
doorscan inspect ~/Downloads/example.deb
doorscan inspect ~/Downloads/MyApp-1.2.0.AppImage
doorscan inspect ~/Downloads/installer.run

# Export compact JSON (or --full-json for raw file & ASAR entries)
doorscan inspect ~/Downloads/example.deb --json

# Compare two versions side-by-side
doorscan diff app_1.0.0.deb app_1.0.1.deb

# List Downloads folders with audit & dpkg install status
doorscan downloads

# Check pending APT upgrades (add --download to stage .debs unprivileged and audit)
doorscan apt-check --download

# Audit pending Flatpak updates (or --installed for all installed Flatpaks)
doorscan flatpak-check --installed

# View local audit history
doorscan history

# Launch the PyQt6 desktop UI (optionally opening a file immediately)
doorscan-gui
doorscan-gui ~/Downloads/example.deb
```

---

## Development & Testing

DoorScan requires no virtual environment or external test runner:

```bash
QT_QPA_PLATFORM=offscreen PYTHONPATH=src python3 -W default -m unittest discover -s tests -v
```

---

## Security & Trust Model

- **Read-only by default**: Inspection never unpacks files to system directories, never runs maintainer scripts, never executes `.AppImage` binaries or `.sh`/`.run` installers, and never modifies system state.
- **Explicit privilege elevation**: Every state-changing action (`Approve & Install`, `Upgrade`, `Hold/Unhold`, `Refresh APT Lists`) validates inputs strictly, uses argument arrays (never `shell=True`), prompts via KDE's native PolicyKit (`pkexec`) dialog, and streams live command output.
- **Reversible quarantine**: Rejecting an archive moves it into `~/.local/share/doorscan/rejected/` rather than permanently deleting it.

## License

MIT — see [LICENSE](LICENSE).
