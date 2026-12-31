#!/usr/bin/env bash
# Install zeroday as a systemd user service (Kali / Ubuntu / Debian / Red Hat / Fedora).
# Run from the repo folder:  ./scripts/service/install-systemd.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p "$HOME/.config/systemd/user"
sed -e "s|/home/YOU/zeroday01|$(pwd)|g" scripts/service/zeroday.service \
  > "$HOME/.config/systemd/user/zeroday.service"
systemctl --user daemon-reload
systemctl --user enable --now zeroday.service
echo "[+] zeroday service running. Logs: journalctl --user -u zeroday -f"
echo "    Survive logout/reboot: loginctl enable-linger $USER"
