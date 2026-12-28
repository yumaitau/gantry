#!/bin/sh
# Makes one archive with everything that is needed to install Gantry without a network.
# usage: offline-bundle.sh <version> <amd64|arm64> <image in the local Docker> <program archive> <folder for the result>
set -eu

[ $# = 5 ] || { sed -n '2,3p' "$0" >&2; exit 2; }
version=$1 arch=$2 image=$3 program=$4 out=$5
here=$(cd "$(dirname "$0")" && pwd)
name="gantry-$version-offline-linux-$arch"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Its components are for one processor, and so is everything else in the archive.
built_for=$(docker image inspect --format '{{.Architecture}}' "$image")
[ "$built_for" = "$arch" ] || { echo "$image is for $built_for, not for $arch" >&2; exit 1; }

mkdir -p "$work/$name/docs" "$out"
docker save "$image" | gzip -n > "$work/$name/gantry-$version-image-linux-$arch.tar.gz"
cp "$program" "$work/$name/"
# As "helm package" does it, so that the machine for releases does not need Helm.
mkdir "$work/chart"
cp -R "$here/helm/gantry" "$work/chart/gantry"
sed -e "s/^version: .*/version: $version/" -e "s/^appVersion: .*/appVersion: \"$version\"/" "$here/helm/gantry/Chart.yaml" > "$work/chart/gantry/Chart.yaml"
COPYFILE_DISABLE=1 tar -C "$work/chart" -czf "$work/$name/gantry-$version.tgz" gantry
cp "$here/kubernetes-restore.yaml" "$work/$name/"
cp "$here/OFFLINE.md" "$work/$name/README.md"
cp "$here/../LICENSE" "$here/../NOTICE" "$work/$name/"
# All guides, because they refer to each other, but not the pictures.
(cd "$here/../docs" && find . -name '*.md' ! -path './research/*' -exec tar -cf - {} +) | tar -C "$work/$name/docs" -xf -
cp "$here/../CHANGELOG.md" "$work/$name/"
echo "$image" > "$work/$name/IMAGE"
(cd "$work/$name" && find . -type f ! -name SHA256SUMS | LC_ALL=C sort | xargs sha256sum > "$work/SHA256SUMS" && mv "$work/SHA256SUMS" .)
# Not compressed: what is in it is.
tar -C "$work" -cf "$out/$name.tar" "$name"
echo "$out/$name.tar"
