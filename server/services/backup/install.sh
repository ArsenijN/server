#!/usr/bin/env bash
# Install or update the nightly backup on the server:  sudo bash install.sh PUBLIC_KEY.asc
# (the key only the first time). Mount the share first; see README.md.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
for c in sqlite3 zstd gpg runuser; do command -v "$c" >/dev/null || { echo "missing: $c" >&2; exit 1; }; done
if [ $# -ge 1 ]; then
    grep -q 'BEGIN PGP PUBLIC KEY' "$1" || { echo "$1 is not a public key" >&2; exit 1; }
    if grep -q 'PRIVATE KEY' "$1"; then echo "$1 holds a PRIVATE key: keep it off this server" >&2; exit 1; fi
    install -o root -g root -m 644 "$1" /etc/fluxdrop-backup.pub.asc
fi
[ -f /etc/fluxdrop-backup.pub.asc ] || { echo "usage: sudo bash install.sh PUBLIC_KEY.asc" >&2; exit 1; }
[ -f /etc/fluxdrop-backup.env ] ||
    install -o root -g root -m 644 "$here/fluxdrop-backup.env.sample" /etc/fluxdrop-backup.env
# shellcheck disable=SC1091
. /etc/fluxdrop-backup.env
id "$SITE_USER" >/dev/null
install -o root -g root -m 755 "$here/fluxdrop-backup" "$here/fluxdrop-backup-alert" /usr/local/sbin/
install -o root -g root -m 644 "$here/fluxdrop-backup.service" "$here/fluxdrop-backup.timer" /etc/systemd/system/
sed "s/@SITE_USER@/$SITE_USER/" "$here/fluxdrop-backup-failed.service" >/etc/systemd/system/fluxdrop-backup-failed.service
chmod 644 /etc/systemd/system/fluxdrop-backup-failed.service
systemctl daemon-reload
echo "Running the first backup..."
systemctl start fluxdrop-backup.service || { journalctl -u fluxdrop-backup -n 15 --no-pager; exit 1; }
journalctl -u fluxdrop-backup -n 3 --no-pager -o cat
systemctl enable --now fluxdrop-backup.timer
systemctl list-timers fluxdrop-backup.timer --no-pager
