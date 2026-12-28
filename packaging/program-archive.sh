#!/bin/sh
# Makes the archive for machines without containers, with the program from an image.
# usage: program-archive.sh <version> <amd64|arm64> <image in the local Docker> <folder for the result>
set -eu

[ $# = 4 ] || { sed -n '2,3p' "$0" >&2; exit 2; }
version=$1 arch=$2 image=$3 out=$4
here=$(cd "$(dirname "$0")" && pwd)
name="gantry-$version-linux-$arch"
work=$(mktemp -d)
container=$(docker create "$image")
trap 'docker rm -v "$container" > /dev/null; rm -rf "$work"' EXIT

mkdir -p "$work/$name/models" "$out"
docker cp "$container:/usr/local/bin/gantry" "$work/$name/gantry"
docker cp "$container:/usr/share/gantry/ocr" "$work/$name/models/ocr"
cp -R "$here/systemd" "$here/install.sh" "$work/$name/"
cp "$here/../LICENSE" "$here/../NOTICE" "$here/../README.md" "$here/../CHANGELOG.md" "$work/$name/"
cp "$here/../docs/LINUX_AND_OFFLINE.md" "$work/$name/INSTALL.md"
if tar --version | grep -q GNU; then
  # The same content always gives the same archive.
  set -- --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$(git -C "$here" log -1 --format=%ct)"
else
  set --
fi
COPYFILE_DISABLE=1 tar -C "$work" "$@" -czf "$out/$name.tar.gz" "$name"
echo "$out/$name.tar.gz"
