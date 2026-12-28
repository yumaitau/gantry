# Gantry without a network

Everything here is for one type of processor, and nothing is downloaded during the installation.

| File | What it is for |
| :--- | :--- |
| `gantry-*-image-linux-*.tar.gz` | The container image. `IMAGE` has its name. |
| `gantry-<version>.tgz` | The Helm chart, for Kubernetes |
| `kubernetes-restore.yaml` | Restores a backup on Kubernetes |
| `gantry-*-linux-*.tar.gz` without `image` in the name | The program with an installer, for Linux with systemd |
| `docs/` | The guides |
| `SHA256SUMS` | The digests of all of these |

1. Check that nothing was damaged on the way: `sha256sum --check SHA256SUMS`. That does not show who made the files. The signature of the archive does, and you check that before you bring it here, or here with the keys of Sigstore: see `docs/LINUX_AND_OFFLINE.md`.
2. Go on with `docs/KUBERNETES.md` or `docs/LINUX_AND_OFFLINE.md`.
