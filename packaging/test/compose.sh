#!/bin/sh
# Starts Gantry with docker-compose.yml and an image, as docs/ADMIN_GUIDE.md says, and uses it.
# usage: compose.sh <image in the local Docker>
set -eu

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
port=18090
cd "$work"
# It has its own name, so that it cannot touch another Gantry.
compose() { docker compose --project-name "gantry-test-$$" "$@"; }
finish() {
  code=$?
  [ $code = 0 ] || compose logs --tail 40 || true
  compose down --volumes > /dev/null 2>&1 || true
  rm -rf "$work"
  exit $code
}
trap finish EXIT

sed "s/container_name: gantry\$/container_name: gantry-test-$$/" "$here/../../docker-compose.yml" > docker-compose.yml
start() { # start <first password>
  (umask 077; printf 'GANTRY_IMAGE=%s\nGANTRY_PORT=%s\nGANTRY_ADMIN_PASSWORD=%s\n' "$image" $port "$1" > .env)
  compose up -d --no-build
}
ready() { for _ in $(seq "$1"); do curl -fs http://127.0.0.1:$port/readyz > /dev/null && return 0; sleep 1; done; return 1; }

image=$1
echo "--- with a password from the guide"
start replace-with-a-long-random-passphrase
if ready 5; then echo "It starts with a password that everybody knows" >&2; exit 1; fi
compose logs | grep 'example password' > /dev/null

echo "--- with one of its own"
password=$(openssl rand -hex 16)
start "$password"
ready 30
sh "$here/smoke.sh" http://127.0.0.1:$port "$password"

echo "--- started again"
compose restart
ready 30
sh "$here/smoke.sh" http://127.0.0.1:$port "$password"
[ "$(docker inspect "gantry-test-$$" --format '{{.HostConfig.ReadonlyRootfs}} {{.Config.User}}')" = "true 65532:65532" ]
echo "It works with Docker Compose"
