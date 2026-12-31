#!/bin/sh
# Installs the archive in a container with systemd, uses it, and installs it again as an update.
# usage: systemd.sh <program archive> [image with systemd]
# What is in single quotes is for the shell in the container.
# shellcheck disable=SC2016
set -eu

archive=$1 system=${2:-almalinux/10-init@sha256:23e971919940bec58a6bd560691f1368ce103ecfb4776386acd5af0c3ad2a549}
here=$(cd "$(dirname "$0")" && pwd)
name="gantry-test-systemd-$$"
finish() {
  code=$?
  [ $code = 0 ] || docker exec "$name" journalctl -u gantry --no-pager -n 40 || true
  docker rm -f "$name" > /dev/null
  exit $code
}
trap finish EXIT

# systemd needs these rights to isolate services. It has no network: Gantry must not need one.
docker run -d --name "$name" --privileged --network none --tmpfs /run --tmpfs /tmp "$system" > /dev/null
in_it() { docker exec "$name" "$@"; }
for _ in $(seq 30); do in_it systemctl is-system-running 2> /dev/null | grep -qE 'running|degraded' && break; sleep 1; done

docker cp "$archive" "$name:/root/gantry.tar.gz"
docker cp "$here/smoke.sh" "$name:/root/smoke.sh"
in_it sh -c 'mkdir /root/new && tar -xzf /root/gantry.tar.gz -C /root/new --strip-components=1'
in_it /root/new/install.sh
in_it systemctl enable --now gantry
wait_ready() { in_it sh -c 'for _ in $(seq 30); do curl -fs http://127.0.0.1:8080/readyz > /dev/null && exit 0; sleep 1; done; exit 1'; }
wait_ready

# The generated password has to be changed before anything else.
in_it sh -c '
  set -eu
  first=$(cat /var/lib/gantry/bootstrap-admin-password.txt)
  curl -fsS -c /tmp/jar -H "Content-Type: application/json" -d "{\"user\":\"admin\",\"password\":\"$first\"}" http://127.0.0.1:8080/api/v4/auth/login > /dev/null
  curl -fsS -b /tmp/jar -H "Content-Type: application/json" -d "{\"password\":\"a-password-for-the-test\",\"current_password\":\"$first\"}" http://127.0.0.1:8080/api/v4/user/admin > /dev/null
  [ ! -e /var/lib/gantry/bootstrap-admin-password.txt ]'
in_it sh /root/smoke.sh http://127.0.0.1:8080 a-password-for-the-test

echo "--- isolation"
in_it systemd-analyze security gantry --no-pager | tail -1
in_it sh -c 'ps -o user= -p "$(systemctl show -p MainPID --value gantry)"' | grep -x gantry
[ "$(in_it stat -c '%a %U' /var/lib/gantry)" = "700 gantry" ]
[ "$(in_it stat -c '%a %U' /etc/gantry/gantry.env)" = "600 root" ]
# It says that it made a password, and nothing else.
# There is no antivirus here, and Gantry says so.
in_it journalctl -u gantry --no-pager | grep -q "no antivirus is set up"
if in_it journalctl -u gantry --no-pager | grep -E '"level":"(ERROR|WARN)"' | grep -vE 'bootstrap password|no antivirus is set up'; then echo "Gantry complained" >&2; exit 1; fi

# A scanner outside of the service has to find the copies that it is asked to look at.
in_it sh -c 'tr "\0" "\n" < "/proc/$(systemctl show -p MainPID --value gantry)/environ"' | grep -x TMPDIR=/var/cache/gantry
[ "$(in_it stat -c '%a %U' /var/cache/gantry)" = "700 gantry" ]

echo "--- an update that fails half-way"
in_it sh -c 'echo GANTRY_SIGN_IN_NOTICE=kept >> /etc/gantry/gantry.env; cp /usr/local/bin/gantry /root/first; echo >> /root/new/gantry'
in_it sh -c 'mkdir /root/broken && printf "#!/bin/sh\nexit 1\n" > /root/broken/chown && chmod +x /root/broken/chown'
if in_it sh -c 'PATH=/root/broken:$PATH /root/new/install.sh'; then echo "It did not fail" >&2; exit 1; fi
wait_ready

echo "--- the same update again, with something in the way that nobody but root can delete"
in_it sh -c 'mkdir /var/cache/gantry/stuck && touch /var/cache/gantry/stuck/file'
in_it /root/new/install.sh
wait_ready
same() { [ "$(in_it sh -c "sha256sum < $1")" = "$(in_it sh -c "sha256sum < $2")" ]; }
same /usr/local/bin/gantry /root/new/gantry
same /usr/local/bin/gantry.previous /root/first
in_it cp /usr/local/bin/gantry /root/second
in_it grep -x GANTRY_SIGN_IN_NOTICE=kept /etc/gantry/gantry.env
in_it sh /root/smoke.sh http://127.0.0.1:8080 a-password-for-the-test
in_it journalctl -u gantry --no-pager | grep -c 'stopped cleanly'

echo "--- an update to a program that does not start"
in_it sh -c 'printf "#!/bin/sh\n[ \"\$1\" = --version ] && echo broken\n" > /root/new/gantry'
if in_it /root/new/install.sh; then echo "It says that all is well" >&2; exit 1; fi
same /usr/local/bin/gantry.previous /root/second
