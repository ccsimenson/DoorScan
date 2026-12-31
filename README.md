# DoorScan

Trust-first Linux software auditor and (Stage 2) PyQt6 KDE Discover-style update & install manager (`org.doorscan.DoorScan`).

## Stage 1 Capabilities (Stdlib-First, Strictly Read-Only)

- **Archive Inspection (`.deb`, `.tar.gz`, `.tar.xz`, `.tar.zst`)** without extracting to system paths.
- **Metadata & APT Provenance**: SHA-256, maintainer, size deltas, and Official Distro vs. Third-Party Vendor repo + `Signed-By` keyring resolution across both `.list` and Ubuntu 24.04 DEB822 `.sources` files.
- **Maintainer Script Auditing**: Extracts `preinst`, `postinst`, `prerm`, `postrm`, flags risky patterns (`sources.list.d`, `curl`/`wget`, `chmod +s`/`setcap`, `systemctl enable`, `sudoers`, user/group edits, piped shell exec), and diffs scripts across versions.
- **File & Native Binary Inventory**: Flags persistence/privilege paths (`systemd`, `autostart`, `cron`, `dbus-1`, `polkit-1`, `udev`, `sudoers`, `pam.d`), SUID/SGID executables, path traversal hazards, ELF magic headers, and significant size jumps.
- **Electron `.asar` & High-Entropy Payload Detection (Umber Finch class)**:
  - Pure-Python Chromium Pickle JSON header parsing directly from the tar stream.
  - Clean rollup summaries for rotated hashed JS/CSS/V8 chunks (`index.chunk-*.js`).
  - Deterministic rules (`ASAR-ENC-001`, `ASAR-ENC-002`, `ASAR-WASM-001`, `ASAR-UNP-001`, `ASAR-NAT-001`, `ASAR-NAT-002`, `ASAR-HASH-001`, `JS-FP-001`, `JS-ANTI-001`, `JS-TLS-001`, `JS-INPUT-001`, `JS-ENV-001`) plus compound escalation floors (`COMP-001`, `COMP-002`).
- **SQLite History Store**: Auto-diffs newly inspected archives against the previous version in `~/.local/share/doorscan/history.db`.
- **Background Downloads Watcher**: Pure-Python Linux `inotify` (`IN_CLOSE_WRITE | IN_MOVED_TO`, no `inotify-tools` needed) with `notify-send` alerts and `systemd --user` service template.
- **APT Pre-Install Hook**: Warn-only `DPkg::Pre-Install-Pkgs` Version 2 template (never blocks or hangs unattended/non-TTY runs).

## Quick Usage (No Virtualenv Required)

```bash
# Inspect an archive (auto-diffs against previous version in ~/.local/share/doorscan/history.db)
PYTHONPATH=src python3 -m doorscan inspect ~/Downloads/example.deb

# Diff two versions explicitly
PYTHONPATH=src python3 -m doorscan diff app_1.0.0.deb app_1.0.1.deb

# Check pending APT upgrades (add --download to stage .debs unprivileged and audit them)
PYTHONPATH=src python3 -m doorscan apt-check --download

# View local audit history
PYTHONPATH=src python3 -m doorscan history

# Watch ~/Downloads, ~/Downloads/deb_files, and ~/Downloads/gz_files
PYTHONPATH=src python3 -m doorscan watch

# Launch the native PyQt6 desktop UI (Stage 2)
PYTHONPATH=src python3 -m doorscan gui
# Or open a specific package directly in the UI:
PYTHONPATH=src python3 -m doorscan gui ~/Downloads/example.deb

# Run full unit + offscreen UI test suite
QT_QPA_PLATFORM=offscreen PYTHONPATH=src python3 -W default -m unittest discover -s tests -v
```

## KDE Plasma Desktop & Dolphin Service Menu

```bash
# Install desktop launcher
mkdir -p ~/.local/share/applications
cp packaging/desktop/org.doorscan.DoorScan.desktop ~/.local/share/applications/

# Install Dolphin right-click "Scan with DoorScan" menu (Plasma 5 and/or Plasma 6)
mkdir -p ~/.local/share/kservices5/ServiceMenus ~/.local/share/kio/servicemenus
cp packaging/desktop/doorscan-dolphin-servicemenu.desktop ~/.local/share/kservices5/ServiceMenus/
cp packaging/desktop/doorscan-dolphin-servicemenu.desktop ~/.local/share/kio/servicemenus/
chmod +x ~/.local/share/kio/servicemenus/doorscan-dolphin-servicemenu.desktop
```
