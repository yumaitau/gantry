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
- **It can connect only to the cluster's name servers** until you list your identity provider, SIEM, antivirus, and mail server in `networkPolicy.egress`. This and the ingress rules in [Who may connect](#who-may-connect) need a network plugin that enforces `NetworkPolicy`, such as Calico or Cilium. Name servers usually pass questions on to the outside, so this does not stop everything that could leave that way.
- If the cluster hides the addresses of mail servers, all of them share the 20 connections that one address may have. Set `externalTrafficPolicy: Local` on the Service, or `GANTRY_SMTP_CONNECTIONS_EACH` to `0`.
- **By default, every reachable client can connect to every enabled port** (`networkPolicy.from`, `icapFrom`, and `smtpFrom` all start empty). Restrict them as described in [Who may connect](#who-may-connect).

## Who may connect

The chart installs a `NetworkPolicy` by default (`networkPolicy.enabled: true`), but all three ingress peer lists start empty so that new and upgraded installations do not lock out legitimate traffic unexpectedly:

| Service | Value | Default | When the list is empty |
| :--- | :--- | :--- | :--- |
| HTTP (console and API, port 8080) | `networkPolicy.from` | `[]` | Every client that can reach the cluster network can connect to the console and API. |
| ICAP (web proxy gateway, port 1344, when `icap.enabled` is `true`) | `networkPolicy.icapFrom` | `[]` | Every client that can reach the ICAP port can use it **without signing in**. |
| SMTP (mail gateway, port 2525, when `smtp.enabled` is `true`) | `networkPolicy.smtpFrom` | `[]` | Every client that can reach the SMTP port can send mail to the gateway **without signing in**. |

Setting `networkPolicy.enabled: false` removes the `NetworkPolicy` altogether, leaving HTTP, ICAP, SMTP, and all outbound egress unrestricted.

At install and upgrade time, Helm prints a **Who may connect** summary and warns for every enabled service that is open, disabled, or matched by a wildcard rule. The chart also passes the effective peer policy into Gantry (`GANTRY_HTTP_PEER_POLICY`, and `GANTRY_ICAP_PEER_POLICY` / `GANTRY_SMTP_PEER_POLICY` when enabled) so status views show the same state. Do not set those variables under `settings`: the chart computes them from `networkPolicy` and refuses manual overrides.

### Cluster CNI enforcement is required

Kubernetes stores `NetworkPolicy` objects even in clusters whose network plugin ignores them (Flannel on its own, for example). Setting `networkPolicy.from`, `icapFrom`, `smtpFrom`, or `egress` **only blocks unlisted traffic if your cluster runs a network plugin that enforces `NetworkPolicy`, such as Calico or Cilium**. Neither Helm nor Gantry can verify CNI enforcement from inside the pod — confirm enforcement directly in your cluster (for instance, by verifying that an unlisted pod cannot reach Gantry).

Kubernetes adds the rules of all `NetworkPolicy` objects together. If another policy in the namespace also selects Gantry's pod, a client that either of them allows can connect, and neither Helm nor Gantry reports it. `kubectl -n gantry get networkpolicy` lists them all.

### Wildcard and broad peer rules

A non-empty peer list still leaves a service open if any entry is a wildcard:

- Any `/0` CIDR such as `0.0.0.0/0` or `::/0` (even with `except`, because the rest of the address family remains open), or two `/1` ranges that together cover an entire address family (`0.0.0.0/1` + `128.0.0.0/1`, or `::/1` + `8000::/1`).
- An empty `namespaceSelector: {}` (including `{ matchLabels: {} }` or `{ matchExpressions: [] }`), even when paired with a `podSelector`, because any namespace in the cluster can self-label pods to match it.
- A tautological `namespaceSelector` matching `kubernetes.io/metadata.name` with `operator: Exists`, which matches every namespace in Kubernetes 1.21+.

The chart detects those wildcard rules and no others. Rules that are merely wide, such as four `/2` ranges or a `namespaceSelector` with only `NotIn` or `DoesNotExist`, count as configured rules, so read them through yourself. The Helm notes, the start-up log and the console all say that the width is not checked. For a wildcard it warns in Helm notes, and reports `unrestricted_rule` instead of `network_policy`. One narrower selector is treated as a configured rule (`network_policy`) but still warrants care:

- `podSelector: {}` alone (with no `namespaceSelector`) matches **every pod in Gantry's own namespace**, not other namespaces or external IPs. That is fine when Gantry runs in a dedicated `gantry` namespace, or can be narrowed with `podSelector.matchLabels` if other workloads share the namespace.

### Ingress, LoadBalancer, and NodePort caveats

`NetworkPolicy` restricts which cluster pods or source IP ranges can reach Gantry's pod ports — it does **not** restrict end clients behind an Ingress controller or an external load balancer:

- When `ingress.enabled` is `true` and `networkPolicy.from` allows the Ingress controller namespace, configure IP allowlists or authentication controls at the Ingress controller or load balancer too.
- When `service.type`, `icap.service.type`, or `smtp.service.type` is `LoadBalancer` or `NodePort`, Kubernetes defaults to `externalTrafficPolicy: Cluster`, which can SNAT external client addresses to a node IP. Restrict access at the load balancer or network firewall as well.

### Impact on existing installations

Upgrading to this chart does **not** drop traffic automatically. Existing installations with `networkPolicy.enabled: false` or empty `from`, `icapFrom`, or `smtpFrom` continue allowing reachable clients after upgrade while making that openness visible in Helm notes and Gantry status. Once a service has non-empty non-wildcard peer rules (`network_policy`), adding or removing individual peers updates only the `NetworkPolicy` object without restarting the pod. **Gantry restarts once when the answer to "who may connect" changes for a service,** because the pod is told: with the first rule, when you clear the list, when you replace a wildcard rule with exact peers or add one, and when you switch `networkPolicy.enabled`.

Two cases need a look before the upgrade:

- If `settings` has `GANTRY_ICAP_BIND` or `GANTRY_SMTP_BIND`, `helm upgrade` now refuses, names `icap.enabled` or `smtp.enabled` and the port, and changes nothing. Remove the setting and turn on `icap.enabled` or `smtp.enabled`, which also adds the Service. **Gantry then listens on port 1344 for ICAP and 2525 for mail.** If you used another port, such as 11344, change your own Service and the proxies or mail servers behind it at the same time.
- If one of them is in `existingSecret`, which the chart cannot read, the gateway goes on working. The Helm notes say `off in this chart. A gateway set in the Secret is not shown here`, and the console shows it as open to every client that can reach it, whatever `networkPolicy` says. Move it to `icap.enabled` or `smtp.enabled` too.

**In both cases, fill in `networkPolicy.icapFrom` or `networkPolicy.smtpFrom` in the same upgrade.** Turning the gateway on in the chart opens its port in the `NetworkPolicy`, and with an empty list for everybody who reaches it, without signing in. A gateway that listened only inside of the pod, on `127.0.0.1`, listens on the network then. Afterwards, try the port from a pod that should not reach it.

For mail, the chart also needs `GANTRY_SMTP_UPSTREAM` and `GANTRY_SMTP_ALLOWED_DOMAINS` under `settings`, and refuses the upgrade if they are only in the Secret. Copy these two over first. They are no secrets.

### Restrict each service

1. Confirm your cluster's CNI enforces `NetworkPolicy` (such as Calico or Cilium).
2. Identify the exact peers for each enabled service:
   - **HTTP (`networkPolicy.from`)**: your Ingress controller namespace/pods, or the CIDR of a load balancer or reverse proxy in front of Gantry.
   - **ICAP (`networkPolicy.icapFrom`)**: your web proxy pods (`namespaceSelector` + `podSelector`) or proxy IP CIDRs (`ipBlock.cidr`).
   - **SMTP (`networkPolicy.smtpFrom`)**: your inbound mail relay pods or mail server IP CIDRs (`ipBlock.cidr`).
3. Add those peers to `gantry-values.yaml`, keeping `networkPolicy.enabled: true`:

   ```yaml
   networkPolicy:
     enabled: true
     from:
       - namespaceSelector:
           matchLabels: { kubernetes.io/metadata.name: ingress-nginx }
         podSelector:
           matchLabels: { app.kubernetes.io/component: controller }
     icapFrom:
       - ipBlock: { cidr: 10.40.0.10/32 }   # web proxy
     smtpFrom:
       - ipBlock: { cidr: 10.50.0.20/32 }   # inbound mail relay
   ```

4. Apply the change. Gantry restarts if a service gets its first rule or loses a wildcard rule, so choose a quiet time:

   ```bash
   helm upgrade gantry packaging/helm/gantry --namespace gantry --values gantry-values.yaml --wait
   ```

5. Check the **Who may connect** section of the Helm output, inspect `kubectl -n gantry get networkpolicy gantry -o yaml`, confirm expected clients connect, and test that an unlisted client is blocked by the CNI.

### Reverse a restriction if a needed peer is blocked

If a legitimate client stops connecting after you add peer rules (for example, because a load balancer rewrites source IPs via SNAT or a pod label did not match):

- **Reopen a single service** by clearing its peer list back to `[]` in `gantry-values.yaml` (`from: []`, `icapFrom: []`, or `smtpFrom: []`) and running `helm upgrade`, or override it directly on the command line:

  ```bash
  helm upgrade gantry packaging/helm/gantry --namespace gantry --values gantry-values.yaml \
    --set-json 'networkPolicy.from=[]' --wait
  ```

  This restarts Gantry once. To open it without a restart, run `kubectl -n gantry edit networkpolicy gantry` and add the client there. The next `helm upgrade` can undo that, so add it to `gantry-values.yaml` too.

- **Or roll back the release** if this upgrade only changed `networkPolicy` values (and did not upgrade Gantry's version or grow a volume — see [Update](#update)):

  ```bash
  helm rollback gantry -n gantry --wait
  ```

## Web proxies and mail

`icap.enabled` and `smtp.enabled` each add a Service, `gantry-icap` and `gantry-smtp`. Set their `service.type` to `LoadBalancer` for clients outside of the cluster, and list who may connect in `networkPolicy.icapFrom` and `networkPolicy.smtpFrom` (see [Who may connect](#who-may-connect)). The gateways have more settings, such as [which policy checks uploads](ICAP_MFT_INTEROP.md#checking-outbound-files).

## Update

[Make a backup](#back-up-and-restore), read the [changelog](../CHANGELOG.md) and the [0.1.4 upgrade checklist](admin/upgrade-to-0.1.4.md), then run `helm upgrade` with the new chart and the same values. If people sign in through OpenID Connect, the new pod refuses to start and changes nothing until you set `settings.GANTRY_RETIRE_OIDC_SIGN_IN` to `"true"`: read [who is affected](ENTRA_SAML.md#before-upgrading) first. `helm rollback` is enough to go back as long as you have not set it. Gantry stops for the time of a restart. Existing installations with empty `networkPolicy.from`, `icapFrom`, or `smtpFrom` (or `networkPolicy.enabled: false`) keep allowing reachable clients on upgrade rather than dropping traffic unexpectedly; review the **Who may connect** summary printed by Helm to tighten access when ready. It changes the database itself if it has to. **An older version may not start with a database that a newer one has changed**, so do not use `helm rollback` to go back from there: it starts the older version with the newer database. Stop Gantry and restore the backup first, [in this order](admin/deployment-guide.md#update-and-go-back).

**Backups can be turned on later,** and volumes can grow, if the storage class allows it: change the values and run `helm upgrade`. A volume cannot shrink, so keep the larger size in your values, and do not roll back to a release from before it grew. A claim that you named in `existingClaim` does not grow with the values: change its size with `kubectl -n gantry edit pvc`.

## Back up and restore

With `backup.enabled`, Gantry [makes and checks a backup every day](BACKUP_AND_DR.md#let-gantry-make-them) on a volume of its own. Make one now with:

```bash
kubectl -n gantry exec gantry-0 -- gantry --backup /backups/gantry
```

That volume is in the same cluster. Copy the backups, or snapshots of the volume, to another place too. The keys are not in them.

**To restore one, use a new volume.** Then the old one stays as it is, in case you still need something from it.

1. Stop Gantry: run `helm upgrade` as before, with `--set stopped=true`.
2. In [`kubernetes-restore.yaml`](../packaging/kubernetes-restore.yaml), fill in the name of the backup, the image, the size of the volume, and **a new name for the volume, in two places.** Take one that `kubectl -n gantry get pvc` does not show, such as `gantry-data-20270102`, each time you restore. As long as it says `gantry-data-NEW`, Kubernetes refuses the volume, and nothing is restored. The names of the backups are in the log of Gantry. Then run it, and read what it says:

   ```bash
   kubectl apply -f kubernetes-restore.yaml
   until kubectl -n gantry get pod gantry-restore -o jsonpath='{.status.phase}' | grep -E 'Succeeded|Failed'; do sleep 5; done
   kubectl -n gantry logs gantry-restore
   ```

   **Go on only if it says `Succeeded`.** Otherwise Gantry would start without any data. To try again, delete the pod, and take another new name for the volume.

   **Do not delete a claim to make room for a restore.** After an earlier restore, Gantry lives on the claim that `persistence.existingClaim` names in your values, and that can be the only place with the present data.

3. Delete the pod: `kubectl -n gantry delete pod gantry-restore`
4. In your values, set `persistence.existingClaim` to the new name, and run `helm upgrade` without `stopped`. Keep that value from now on: without it, Gantry goes back to its first volume, `gantry-data`.
5. Keep the volume from before until you are sure that nothing is missing. If you delete its claim then, look first that `kubectl -n gantry get pod gantry-0 -o jsonpath='{.spec.volumes[*].persistentVolumeClaim.claimName}'` does not name it.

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
| Clients time out after restricting `networkPolicy.from`, `icapFrom`, or `smtpFrom` | Check pod/namespace labels and whether a load balancer rewrites client source IPs (`externalTrafficPolicy: Local`). To restore access while investigating, clear that peer list with `--set-json 'networkPolicy.from=[]'` (or `icapFrom`/`smtpFrom`) or see [Reverse a restriction](#reverse-a-restriction-if-a-needed-peer-is-blocked). |
| Everybody is told to wait after a few wrong passwords | Set `GANTRY_TRUSTED_PROXIES` to the addresses of your Ingress controller. |

## OpenShift

Nobody has tried it there yet. OpenShift gives each pod a user itself, so set `runAsUser`, `runAsGroup`, and `fsGroup` in `podSecurityContext` to `null`, and its name servers listen on port 5353 in the namespace `openshift-dns`, which goes into `networkPolicy.dns`.

## Try it

`packaging/test/kubernetes.sh` installs the chart in a throwaway cluster on your own machine with [kind](https://kind.sigs.k8s.io), and tries all of this.
