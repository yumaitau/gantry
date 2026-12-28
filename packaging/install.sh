#!/bin/sh
# Installs Gantry as a service on a Linux machine with systemd, or replaces the version that is
# there. It connects to nothing, and leaves settings and data as they are.
set -eu
umask 022

fail() { echo "install.sh: $*" >&2; exit 1; }
digest() { sha256sum < "$1"; }

# Runs at the end of an update, however it ends, so that Gantry does not stay stopped.
start_again() {
  code=$?
  trap - EXIT
  systemctl daemon-reload
  systemctl start gantry || fail "Gantry does not start. Look at: journalctl -u gantry"
  data=$(sed -n 's/^GANTRY_DATA_DIR=//p' /etc/gantry/gantry.env | tail -1 | tr -d "\"'")
  before=$(systemctl show --property NRestarts --value gantry)
  echo "Waiting until Gantry is ready. A new version may have to change the database first."
  while ! /usr/local/bin/gantry --data-dir "${data:-/var/lib/gantry}" --healthcheck > /dev/null 2>&1; do
    if [ "$(systemctl show --property NRestarts --value gantry)" != "$before" ] || ! systemctl is-active --quiet gantry; then
      fail "Gantry does not start. Look at: journalctl -u gantry. The program from before is /usr/local/bin/gantry.previous"
    fi
    sleep 1
  done
  [ $code = 0 ] || fail "the update did not finish. Gantry runs again, but run this once more"
  echo "Gantry is ready"
  exit 0
}

here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || fail "run this as root"
command -v systemctl > /dev/null || fail "this machine has no systemd"
for file in gantry models/ocr systemd/gantry.service systemd/gantry.env; do
  [ -e "$here/$file" ] || fail "$here/$file is missing. Run this from the unpacked archive"
done
# Before anything is changed: the wrong processor, or a glibc that is too old.
new=$("$here/gantry" --version) || fail "the program does not run from here. It needs the archive for $(uname -m), glibc 2.36 or later, and a folder on a disk that is not mounted with noexec, as /tmp and /home sometimes are"

if ! getent passwd gantry > /dev/null; then
  useradd --system --user-group --home-dir /var/lib/gantry --no-create-home --shell /usr/sbin/nologin gantry
fi

# Also if it is just being started again after a failure.
case $(systemctl is-active gantry || true) in
  active | activating | reloading | deactivating)
    echo "Stopping $(/usr/local/bin/gantry --version || echo gantry)"
    trap start_again EXIT
    # Some shells do not run it when the connection is lost or somebody presses Ctrl-C.
    trap 'exit 1' HUP INT TERM
    systemctl stop gantry
    was_running=yes
    ;;
  *) was_running=no ;;
esac

install -d /usr/local/bin /usr/local/share/gantry
new_models=/usr/local/share/gantry/.ocr.new
rm -rf "$new_models"
cp -R "$here/models/ocr" "$new_models"
chown -R root:root "$new_models"
chmod -R u=rwX,go=rX /usr/local/share/gantry "$new_models"
rm -rf /usr/local/share/gantry/ocr
mv "$new_models" /usr/local/share/gantry/ocr
# Not if this version is there already: then the previous one is the one to keep.
if [ -e /usr/local/bin/gantry ] && [ "$(digest "$here/gantry")" != "$(digest /usr/local/bin/gantry)" ]; then
  cp -p /usr/local/bin/gantry /usr/local/bin/gantry.previous
fi
# To a new name first, so that there is never half a program.
install -m 0755 "$here/gantry" /usr/local/bin/.gantry.new
mv -f /usr/local/bin/.gantry.new /usr/local/bin/gantry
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
if [ "$was_running" = no ]; then
  cat <<'NEXT'

1. Look at the settings:       /etc/gantry/gantry.env
2. Start it, now and at boot:  systemctl enable --now gantry
3. Read the first password of the account "admin", unless you set one:
                               cat /var/lib/gantry/bootstrap-admin-password.txt
NEXT
fi
