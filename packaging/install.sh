#!/bin/sh
# Installs Gantry as a service on a Linux machine with systemd, or replaces the version that is
# there. It connects to nothing, and leaves settings and data as they are.
set -eu
umask 022

fail() { echo "install.sh: $*" >&2; exit 1; }

here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || fail "run this as root"
command -v systemctl > /dev/null || fail "this machine has no systemd"
for file in gantry models/ocr systemd/gantry.service systemd/gantry.env; do
  [ -e "$here/$file" ] || fail "$here/$file is missing. Run this from the unpacked archive"
done
# Before anything is changed: the wrong processor, or a glibc that is too old.
new=$("$here/gantry" --version) || fail "this program does not run on this machine. It needs glibc 2.36 or later, and the archive for $(uname -m)"

if ! getent passwd gantry > /dev/null; then
  useradd --system --user-group --home-dir /var/lib/gantry --no-create-home --shell /usr/sbin/nologin gantry
fi

was_running=no
if systemctl is-active --quiet gantry; then
  was_running=yes
  echo "Stopping $(/usr/local/bin/gantry --version)"
  systemctl stop gantry
fi

install -d /usr/local/bin /usr/local/share/gantry
[ ! -e /usr/local/bin/gantry ] || cp -p /usr/local/bin/gantry /usr/local/bin/gantry.previous
# To a new name first, so that there is never half a program.
install -m 0755 "$here/gantry" /usr/local/bin/.gantry.new
mv -f /usr/local/bin/.gantry.new /usr/local/bin/gantry
rm -rf /usr/local/share/gantry/ocr
cp -R "$here/models/ocr" /usr/local/share/gantry/ocr
chown -R root:root /usr/local/share/gantry
chmod -R u=rwX,go=rX /usr/local/share/gantry
install -m 0644 "$here/systemd/gantry.service" /etc/systemd/system/gantry.service
install -d -m 0750 -o root -g gantry /etc/gantry
if [ ! -e /etc/gantry/gantry.env ]; then
  install -m 0600 "$here/systemd/gantry.env" /etc/gantry/gantry.env
fi
if command -v restorecon > /dev/null; then
  restorecon -R /usr/local/bin/gantry /usr/local/share/gantry /etc/gantry /etc/systemd/system/gantry.service || true
fi
systemctl daemon-reload

echo "Installed $new"
if [ "$was_running" = yes ]; then
  systemctl start gantry
  echo "Started it again. Look at it with: systemctl status gantry"
else
  cat <<'NEXT'

1. Look at the settings:       /etc/gantry/gantry.env
2. Start it, now and at boot:  systemctl enable --now gantry
3. Read the first password of the account "admin", unless you set one:
                               cat /var/lib/gantry/bootstrap-admin-password.txt
NEXT
fi
