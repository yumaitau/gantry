#!/bin/sh
# Signs in to a Gantry and lets it clean a file, which starts its sandbox.
# usage: smoke.sh <address> <password of admin> [option for curl]...
set -eu

base=$1 password=$2
shift 2
jar=$(mktemp)
trap 'rm -f "$jar"' EXIT

curl -fsS "$@" "$base/readyz" | grep '"status":"ready"' > /dev/null
curl -fsS "$@" -c "$jar" -H 'Content-Type: application/json' \
  -d "{\"user\":\"admin\",\"password\":\"$password\"}" "$base/api/v4/auth/login" > /dev/null
# curl sends no cookie that is only for HTTPS over HTTP. The jar has it in plain text.
session=$(awk '$6 == "gantry_session" { print $7 }' "$jar")
clean=$(printf '<html><body><p>Kept text</p><script>alert(1)</script></body></html>' |
  curl -fsS "$@" -H "Cookie: gantry_session=$session" -H 'Content-Type: application/octet-stream' \
    --data-binary @- "$base/api/v4/cdr/protect?format=binary&name=page.html")
case $clean in
  *alert*) echo "The script is still in the page: $clean" >&2; exit 1 ;;
  *"Kept text"*) ;;
  *) echo "The page was not cleaned: $clean" >&2; exit 1 ;;
esac
echo "Signed in to $base and cleaned a file"
