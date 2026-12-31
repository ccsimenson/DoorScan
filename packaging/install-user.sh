#!/usr/bin/env bash
# Idempotent per-user installer for DoorScan (no root/sudo required).
# Installs:
#   - ~/.local/bin/doorscan & ~/.local/bin/doorscan-gui
#   - ~/.local/share/applications/org.doorscan.DoorScan.desktop
#   - KDE Plasma 5 & 6 Dolphin "Scan with DoorScan" service menu
#   - ~/.config/systemd/user/doorscan-watcher.service
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="${REPO_DIR}/src"
BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
KIO5_DIR="${HOME}/.local/share/kservices5/ServiceMenus"
KIO6_DIR="${HOME}/.local/share/kio/servicemenus"
SYSTEMD_DIR="${HOME}/.config/systemd/user"

mkdir -p "${BIN_DIR}" "${APP_DIR}" "${KIO5_DIR}" "${KIO6_DIR}" "${SYSTEMD_DIR}"

# 1. CLI & GUI wrappers in ~/.local/bin
cat > "${BIN_DIR}/doorscan" <<EOF
#!/usr/bin/env sh
exec env PYTHONPATH="${SRC_DIR}\${PYTHONPATH:+:\$PYTHONPATH}" python3 -m doorscan "\$@"
EOF
chmod +x "${BIN_DIR}/doorscan"

cat > "${BIN_DIR}/doorscan-gui" <<EOF
#!/usr/bin/env sh
exec env PYTHONPATH="${SRC_DIR}\${PYTHONPATH:+:\$PYTHONPATH}" python3 -m doorscan gui "\$@"
EOF
chmod +x "${BIN_DIR}/doorscan-gui"

# 2. Freedesktop application launcher (explicit Exec path so KDE Plasma finds it regardless of PATH)
sed "s|^Exec=doorscan-gui|Exec=${BIN_DIR}/doorscan-gui|" \
    "${REPO_DIR}/packaging/desktop/org.doorscan.DoorScan.desktop" \
    > "${APP_DIR}/org.doorscan.DoorScan.desktop"

# 3. KDE Plasma 5 & 6 Dolphin right-click service menu
sed "s|^Exec=doorscan-gui|Exec=${BIN_DIR}/doorscan-gui|" \
    "${REPO_DIR}/packaging/desktop/doorscan-dolphin-servicemenu.desktop" \
    > "${KIO5_DIR}/doorscan-dolphin-servicemenu.desktop"
cp "${KIO5_DIR}/doorscan-dolphin-servicemenu.desktop" "${KIO6_DIR}/doorscan-dolphin-servicemenu.desktop"
chmod +x "${KIO5_DIR}/doorscan-dolphin-servicemenu.desktop" "${KIO6_DIR}/doorscan-dolphin-servicemenu.desktop"

# 4. Refresh desktop/KDE caches if available
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${APP_DIR}" >/dev/null 2>&1 || true
fi
if command -v kbuildsycoca6 >/dev/null 2>&1; then
    kbuildsycoca6 >/dev/null 2>&1 || true
elif command -v kbuildsycoca5 >/dev/null 2>&1; then
    kbuildsycoca5 >/dev/null 2>&1 || true
fi

# 5. systemd --user Downloads watcher service
cat > "${SYSTEMD_DIR}/doorscan-watcher.service" <<EOF
[Unit]
Description=DoorScan Downloads Archive Auditor (inotify watcher)
After=graphical-session.target

[Service]
Type=simple
ExecStart=${BIN_DIR}/doorscan watch --dir %h/Downloads --dir %h/Downloads/deb_files --dir %h/Downloads/gz_files
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
EOF

echo "Installed DoorScan wrappers, desktop launcher, Dolphin service menu, and systemd user unit."
echo "Next: systemctl --user daemon-reload && systemctl --user enable --now doorscan-watcher.service"
