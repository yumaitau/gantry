# Gantry on Kubernetes

A Helm chart installs Gantry in a cluster. It is in [`packaging/helm/gantry`](../packaging/helm/gantry), and in the [archive for installation without a network](LINUX_AND_OFFLINE.md#without-a-network).

**Gantry runs as one pod.** Its database is a file on its volume, so a second pod would not make it faster or safer, and the chart has no setting for it. Plan updates of nodes for a quiet time.

**If a node fails, somebody has to act.** Kubernetes cannot know whether Gantry still runs there, and two of them must not use the same data, so it does not start another one. Make sure that the machine is off. Then delete the node, or [mark it as out of service](https://kubernetes.io/docs/concepts/cluster-administration/node-shutdown/#non-graceful-node-shutdown), and the pod moves.

## What you need

- Kubernetes 1.27 or later, and Helm 3 or 4
- A storage class with disks, such as EBS, Azure Disk, Ceph RBD, or Longhorn. **Not NFS, SMB, EFS, or Azure Files:** the database can be damaged there. The chart refuses the access mode `ReadWriteMany`, but it cannot see what kind of storage a class or a claim of yours has.
- The image in a registry that the cluster can reach.

## Install it

1. Make a namespace, and a Secret with the first password of the account `admin`. The chart does not take passwords as values, because Helm stores those where many people can read them.

   ```bash
   kubectl create namespace gantry
   (umask 077; openssl rand -base64 24 | tr -d '\n' > admin-password)
   kubectl -n gantry create secret generic gantry --from-file=GANTRY_ADMIN_PASSWORD=admin-password
   ```

2. Write a file with what is different in your cluster. [`values.yaml`](../packaging/helm/gantry/values.yaml) lists and explains everything.

   ```yaml
   # gantry-values.yaml
   existingSecret: gantry
   publicUrl: https://gantry.agency.gov.au
   settings:
     GANTRY_CLASSIFICATION_PRESET: au_pspf_ism   # cannot be changed once there are files
     GANTRY_REQUIRE_MFA: "true"
     GANTRY_TRUSTED_PROXIES: 10.20.0.0/16        # where your Ingress controller runs
   ingress:
     enabled: true
     className: nginx
     tlsSecret: gantry-web
   networkPolicy:
     from:
       - namespaceSelector:
           matchLabels: { kubernetes.io/metadata.name: ingress-nginx }
     egress:
       - to: [{ ipBlock: { cidr: 10.30.0.15/32 } }]   # SIEM
         ports: [{ port: 6514 }]
   persistence:
     size: 200Gi
   backup:
     enabled: true
     size: 400Gi
   ```

3. Install it, and wait until it is ready.

   ```bash
   helm install gantry packaging/helm/gantry --namespace gantry --values gantry-values.yaml --wait
   ```

4. Sign in as `admin`, with the password from the file. Then keep the password in a safe place and delete the file. Gantry reads it only when it makes the account.

**Let large files through your Ingress controller.** Gantry takes files of up to 100 MB, but controllers often stop at 1 MB. With ingress-nginx, for example, add `nginx.ingress.kubernetes.io/proxy-body-size: 110m` to `ingress.annotations`. If you import [vulnerability data](reference/console/gatekeeper.md#vulnerability-data) in the console, allow `300m`.

## Settings, passwords, and keys

| What | Where |
| :--- | :--- |
| A setting from the [configuration reference](reference/CONFIGURATION.md) | `settings` |
| A password, token, API key, or webhook address from there, and the secrets of connectors and single sign-on | An entry in the Secret that `existingSecret` names. The chart refuses those that it knows by their names in `settings`. |
| The certificate, if Gantry itself should speak HTTPS | A Secret of the type `kubernetes.io/tls`, in `tls.existingSecret` |
| The master key and the signing key | A Secret with `master.key` and `signing.pem`, in `keys.existingSecret` |
| Certificates of your own authority | A ConfigMap, with `extraVolumes`, `extraVolumeMounts`, and `GANTRY_EXTRA_CA_FILE` |

After a change to a Secret, start the pod again: `kubectl -n gantry rollout restart statefulset/gantry`.

**Keep the keys away from the data.** Without `keys.existingSecret`, Gantry makes a signing key on the same volume as the data, and does not encrypt what it stores. The chart does not let you turn encryption on without it, because the only master key would then be lost with the volume. To give it keys before the first start:

```bash
(umask 077; openssl rand -hex 32 > master.key; openssl genpkey -algorithm ed25519 -out signing.pem)
kubectl -n gantry create secret generic gantry-keys --from-file=master.key --from-file=signing.pem
```

Store both files somewhere that does not depend on the cluster. **If the master key is lost, nobody can read the data again.** Check too that your cluster encrypts Secrets in etcd, which not every cluster does.

## What the chart does for safety

- The pod follows the *restricted* [Pod Security Standard](https://kubernetes.io/docs/concepts/security/pod-security-standards/): no root, no capabilities, a file system that cannot be written to, and the system calls of the default seccomp profile. Gantry's own [sandbox](reference/CONFIGURATION.md#7-parser-and-cdr-sandbox) works inside of that.
- It gets no token for the Kubernetes API.
- **It can connect only to the cluster's name servers** until you list your identity provider, SIEM, antivirus, and mail server in `networkPolicy.egress`. This and `networkPolicy.from` need a network plugin that enforces network policies, such as Calico or Cilium. Name servers usually pass questions on to the outside, so this does not stop everything that could leave that way.
- If the cluster hides the addresses of mail servers, all of them share the 20 connections that one address may have. Set `externalTrafficPolicy: Local` on the Service, or `GANTRY_SMTP_CONNECTIONS_EACH` to `0`.
- Everybody who reaches the ports for ICAP and mail can use them. Say who may with `networkPolicy.icapFrom` and `smtpFrom`.

## Web proxies and mail

`icap.enabled` and `smtp.enabled` each add a Service, `gantry-icap` and `gantry-smtp`. Set their `service.type` to `LoadBalancer` for clients outside of the cluster. The gateways have more settings, such as [which policy checks uploads](ICAP_MFT_INTEROP.md#checking-outbound-files).

## Update

[Make a backup](#back-up-and-restore), read the [changelog](../CHANGELOG.md) and, for 0.1.3, [what to look at afterwards](admin/upgrade-to-0.1.3.md), then run `helm upgrade` with the new chart and the same values. Gantry stops for the time of a restart. It changes the database itself if it has to. **An older version may not start with a database that a newer one has changed**, so `helm rollback` alone may not be a way back: restore the backup too.

**Backups can be turned on later,** and volumes can grow, if the storage class allows it: change the values and run `helm upgrade`. A volume cannot shrink, so keep the larger size in your values, and do not roll back to a release from before it grew. A claim that you named in `existingClaim` does not grow with the values: change its size with `kubectl -n gantry edit pvc`.

## Back up and restore

With `backup.enabled`, Gantry [makes and checks a backup every day](BACKUP_AND_DR.md#let-gantry-make-them) on a volume of its own. Make one now with:

```bash
kubectl -n gantry exec gantry-0 -- gantry --backup /backups/gantry
```

That volume is in the same cluster. Copy the backups, or snapshots of the volume, to another place too. The keys are not in them.

**To restore one, use a new volume.** Then the old one stays as it is, in case you still need something from it.

1. Stop Gantry: run `helm upgrade` as before, with `--set stopped=true`.
2. In [`kubernetes-restore.yaml`](../packaging/kubernetes-restore.yaml), fill in the name of the backup, the image, and the size of the volume. The names of the backups are in the log of Gantry. Then run it, and read what it says:

   ```bash
   kubectl apply -f kubernetes-restore.yaml
   until kubectl -n gantry get pod gantry-restore -o jsonpath='{.status.phase}' | grep -E 'Succeeded|Failed'; do sleep 5; done
   kubectl -n gantry logs gantry-restore
   ```

   **Go on only if it says `Succeeded`.** Otherwise Gantry would start without any data. To try again, delete the pod and the claim `gantry-data-restored` first.

3. Delete the pod: `kubectl -n gantry delete pod gantry-restore`
4. In your values, set `persistence.existingClaim: gantry-data-restored`, and run `helm upgrade` without `stopped`. Keep that value from now on: without it, Gantry goes back to the old volume.

If you did not use `keys.existingSecret`, the signing key is on the old volume, and Gantry makes a new one. [Whoever checks its signatures](reference/CONFIGURATION.md#6-encryption-at-rest-and-signing-keys) then needs the new public key.

In a new cluster, install Gantry with `stopped: true` first, and without `--wait`, because its volume is only made when something uses it.

Try this before you need it.

## Remove it

`helm uninstall gantry -n gantry` keeps the volumes with the data and the backups. `kubectl -n gantry get pvc` shows them. If you install Gantry again with the same name, it uses them again.

## If it does not start

| What you see | What to do |
| :--- | :--- |
| The pod restarts again and again after a change | Correct the values and run `helm upgrade` again, or `helm rollback gantry`. `kubectl -n gantry logs gantry-0 --previous` says what was wrong. |
| `ContainerCreating` for minutes | `kubectl -n gantry describe pod gantry-0`. Often a Secret is missing, or the one in `keys.existingSecret` has only one of the two keys: then set `keys.masterKey` or `keys.signingKey` to `false`. |
| The pod is `Pending` | `kubectl -n gantry describe pvc` says why there is no volume. Often the cluster has no default storage class: set `persistence.storageClass`. |
| `CreateContainerConfigError` | The Secret in `existingSecret` does not exist in this namespace. |
| `GANTRY_ADMIN_PASSWORD must be set` | The Secret has no entry with this name. |
| `Refusing to load agency signing key … with overly permissive mode` | Something changed the permissions on the volume, for example a copy to a new one. Give the key the mode `0600` again. |
| Gantry runs, but single sign-on, SIEM, or antivirus do not answer | Add them to `networkPolicy.egress`. If no name is found at all, your cluster has other name servers, for example a cache on each node: change `networkPolicy.dns`. |
| Everybody is told to wait after a few wrong passwords | Set `GANTRY_TRUSTED_PROXIES` to the addresses of your Ingress controller. |

## OpenShift

Nobody has tried it there yet. OpenShift gives each pod a user itself, so set `runAsUser`, `runAsGroup`, and `fsGroup` in `podSecurityContext` to `null`, and its name servers listen on port 5353 in the namespace `openshift-dns`, which goes into `networkPolicy.dns`.

## Try it

`packaging/test/kubernetes.sh` installs the chart in a throwaway cluster on your own machine with [kind](https://kind.sigs.k8s.io), and tries all of this.
