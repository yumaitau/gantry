# Gantry on Linux, and without a network

- [As a service on Linux](#as-a-service-on-linux), without containers
- [Without a network](#without-a-network), for all ways to install Gantry

## As a service on Linux

You need systemd and glibc 2.36 or later, as in Debian 12, Ubuntu 24.04, or RHEL 10. For older systems, use the container.

1. Unpack `gantry-<version>-linux-<arch>.tar.gz` from the [release](https://github.com/yumaitau/gantry/releases), after you [checked it](RELEASES.md#check-what-you-downloaded), and run the installer:

   ```bash
   tar -xzf gantry-0.1.5-linux-amd64.tar.gz
   sudo gantry-0.1.5-linux-amd64/install.sh
   ```

   The program has to be able to run from the folder where you unpack it. If `/tmp` or `/home` are mounted with `noexec`, use another one, such as `/root`. If fapolicyd runs on the machine, it has to trust the program there, and `/usr/local/bin/gantry` after the installation. That has not been tried.

   To make the archive from source, use `packaging/program-archive.sh`.

2. Look at the settings in `/etc/gantry/gantry.env`. Choose the classification scheme now: it cannot be changed once there are files.

3. Start Gantry, now and whenever the machine starts:

   ```bash
   sudo systemctl enable --now gantry
   ```

4. Read the first password, open `http://127.0.0.1:8080` on the machine, and sign in as `admin`. Gantry asks for a new password and then deletes the file.

   ```bash
   sudo cat /var/lib/gantry/bootstrap-admin-password.txt
   ```

Only the machine itself can connect at first. For everybody else, put a reverse proxy with a certificate in front, or give Gantry a certificate in `gantry.env`. If you change `GANTRY_BIND` before the first start, Gantry needs `GANTRY_ADMIN_PASSWORD` there.

| Where | What |
| :--- | :--- |
| `/usr/local/bin/gantry` | The program |
| `/usr/local/share/gantry/ocr` | The models for reading text in pictures |
| `/etc/gantry/gantry.env` | The settings. Only root can read them. |
| `/var/lib/gantry` | The data. Only the account `gantry` can read it. |
| `/var/cache/gantry` | Copies that a scanner on the same machine looks at, such as Microsoft Defender. It is emptied at each start. |
| `journalctl -u gantry` | The log |

**What the service may do.** It runs under an account of its own, without any capability. It can write only to its own folders (`/var/lib/gantry` and `/var/cache/gantry`) and to `/var/backups/gantry`, sees no home folders, devices, or other programs, and has a list of allowed system calls. `systemd-analyze security gantry` shows this. If you need more, for example another folder for backups or a port below 1024, use `systemctl edit gantry`, so that an update does not take it away:

```ini
[Service]
ReadWritePaths=/mnt/backups
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
```

**Update.** [Make a backup](BACKUP_AND_DR.md), then run `install.sh` from the new archive. It stops Gantry, replaces the program, starts it again, and waits until it is ready. Once is enough. If the update breaks off, it starts Gantry again and says that you have to run it once more. If Gantry does not start, it says so and fails. Settings and data stay. The program that was there before is `/usr/local/bin/gantry.previous`. An older version may not start with a database that a newer one has changed. To go back, stop Gantry before you run the older `install.sh`, and restore the backup: [the steps](admin/deployment-guide.md#update-and-go-back).

**Remove.** `systemctl disable --now gantry`, then delete `/etc/systemd/system/gantry.service`, `/usr/local/bin/gantry*`, `/usr/local/share/gantry`, `/var/cache/gantry`, and `/etc/gantry`. The data stays in `/var/lib/gantry` until you delete it.

## Without a network

Gantry itself needs no internet. Each release has one archive per type of processor with everything for the installation: `gantry-<version>-offline-linux-<arch>.tar`. In it are the container image, the Helm chart, the program with its installer, and the guides.

### 1. On a computer with internet

Download the archive, `SHA256SUMS`, and `SHA256SUMS.sigstore.json`, and [check the signature](RELEASES.md#check-what-you-downloaded). You need [Cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3 or later.

If the signature has to be checked again on the other side, take the current keys of Sigstore with you:

```bash
cosign trusted-root create --with-default-services --out trusted_root.json
chmod 0644 trusted_root.json
```

Cosign makes the file readable only for you. It has only public keys in it, so others may read it, and with the second line another account can use it on the other side.

Take that file and Cosign itself over another way than the archive. Otherwise somebody who can change one can change both.

### 2. On the other side

**Take `VERSION` from your own record of what you want to install,** and not from the names of the files that arrived. An older release has a right signature too. `ARCH` is `amd64` or `arm64`. As root, go to the folder with the files, here `/mnt/media`, and give the place of `trusted_root.json`, here `/root`:

```bash
VERSION=0.1.5
ARCH=amd64
cd /mnt/media
cosign verify-blob --bundle SHA256SUMS.sigstore.json --trusted-root /root/trusted_root.json \
  --certificate-identity "https://github.com/yumaitau/gantry/.github/workflows/release.yml@refs/tags/v$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
grep -F "  gantry-$VERSION-offline-linux-$ARCH.tar" SHA256SUMS | sha256sum --check -
```

With these two files, Cosign 3 connects to nothing. It needs no `--offline`, which is deprecated.

**Go on only if Cosign says `Verified OK`, and the last line is the name of your archive with `OK` behind it.** If there is no such line, the archive was not checked.

Unpack it into a folder on a disk of the machine from which programs can run, such as `/root`. Removable media are often read-only, or mounted with `noexec`:

```bash
tar -xf "gantry-$VERSION-offline-linux-$ARCH.tar" -C /root
cd "/root/gantry-$VERSION-offline-linux-$ARCH"
sha256sum --check SHA256SUMS
```

### 3. Install

**As a service:** unpack `gantry-<version>-linux-<arch>.tar.gz` from the archive, and go on [as above](#as-a-service-on-linux).

**With Docker or Podman:** load the image.

```bash
docker load --input "gantry-$VERSION-image-linux-$ARCH.tar.gz"
```

**On Kubernetes:** first make the namespace, the Secret with the first password, and `gantry-values.yaml`, as in steps 1 and 2 of [the guide](KUBERNETES.md#install-it). Then load the image as well, copy it to your own registry, and install the chart from the archive with the address of your registry.

```bash
docker tag "$(cat IMAGE)" registry.agency.internal/gantry:$VERSION
docker push registry.agency.internal/gantry:$VERSION
helm install gantry "gantry-$VERSION.tgz" --namespace gantry --values gantry-values.yaml \
  --set image.repository=registry.agency.internal/gantry
```

### 4. Keep it up to date

These need files that you bring in yourself, because Gantry cannot fetch them:

| What | How |
| :--- | :--- |
| New versions of Gantry | The archive of the next release. Watch the [changelog](../CHANGELOG.md) for security fixes. |
| Antivirus signatures | As the antivirus that you connect describes it, for example a mirror for ClamAV |
| Known malware, YARA rules, and indicators | [Threat feeds](ADMIN_GUIDE.md#3-importing-offline-open-threat-feeds--air-gap-bundles-threat-feeds-tab) |
| Known vulnerabilities of software packages | [The ZIP files of OSV](reference/console/gatekeeper.md#vulnerability-data) |

[An example of the settings](reference/CONFIGURATION.md#24-example-air-gapped-configuration) for a network without internet is in the configuration reference.
