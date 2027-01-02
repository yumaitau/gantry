# Releases

Each version is published on [GitHub](https://github.com/yumaitau/gantry/releases) and as a container image for Intel/AMD and ARM Linux.

```bash
docker pull ghcr.io/yumaitau/gantry:0.1.5
```

| File | What it is |
| :--- | :--- |
| `gantry-<version>-linux-<arch>.tar.gz` | The program, the text recognition models, a service for systemd with an [installer](LINUX_AND_OFFLINE.md#as-a-service-on-linux), and the licences. Needs glibc 2.36 or later, as in Debian 12, Ubuntu 24.04, or RHEL 10. |
| `gantry-<version>-offline-linux-<arch>.tar` | Everything to install Gantry [without a network](LINUX_AND_OFFLINE.md#without-a-network): the image, the Helm chart, the archive above, and the guides |
| `gantry-<version>.cdx.json` | The Debian and Rust packages in the image, in CycloneDX format. The console's JavaScript packages are in `frontend/package-lock.json`. |
| `SHA256SUMS` and `SHA256SUMS.sigstore.json` | Checksums and their signature |

The image has the text recognition models built in and turned on. The installer of the archive turns them on too. If you run the program without it, set `GANTRY_OCR_MODELS` to the folder `models/ocr`.

## Check what you downloaded

Releases are signed by the workflow that builds them, using [Sigstore](https://www.sigstore.dev), so there is no key to look after. The signature proves that a file came from the release workflow in this repository, at the tag you name. You need [Cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3 or later.

```bash
VERSION=0.1.5
SIGNER="https://github.com/yumaitau/gantry/.github/workflows/release.yml@refs/tags/v$VERSION"
ISSUER="https://token.actions.githubusercontent.com"

# The image
cosign verify --certificate-identity "$SIGNER" --certificate-oidc-issuer "$ISSUER" \
  "ghcr.io/yumaitau/gantry:$VERSION"

# The files
FILE="gantry-$VERSION-linux-amd64.tar.gz"
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "$SIGNER" --certificate-oidc-issuer "$ISSUER" SHA256SUMS
grep -F "  $FILE" SHA256SUMS | sha256sum --check -
```

Put the name of the file that you downloaded into `FILE`, and repeat the last line for each other one. **Cosign has to say `Verified OK`, and the last line has to show the name of your file with `OK` behind it.** If there is no such line, the file was not checked: do not use it.

`gh attestation verify <file> --repo yumaitau/gantry` shows which commit and workflow run a file was built from.

Do this before you move files to a network without internet access, because Cosign needs to fetch Sigstore's current keys. You can also [take the keys with you](LINUX_AND_OFFLINE.md#without-a-network).

## Publish a version (maintainers)

1. Set `version` in `Cargo.toml`, `frontend/package.json`, and `packaging/helm/gantry/Chart.yaml` (there also `appVersion`), and move the notes in `CHANGELOG.md` under a heading for it.
2. Merge to `main` and wait for CI to pass. The release stops if it has not.
3. Push a tag with that version: `git tag -a v<version> -m "Gantry <version>" && git push origin v<version>`. Add a suffix, such as `-rc.1`, for a pre-release, which does not become `latest`.
