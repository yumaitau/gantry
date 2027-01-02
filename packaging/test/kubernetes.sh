#!/bin/sh
# Installs the chart in a throwaway cluster on this machine (kind), and uses it.
# It has its own kubeconfig, so it cannot reach any other cluster.
# usage: kubernetes.sh <image in the local Docker>
set -eu

image=$1
here=$(cd "$(dirname "$0")" && pwd)
chart="$here/../helm/gantry"
cluster="gantry-test-$$"
work=$(mktemp -d)
KUBECONFIG="$work/kubeconfig"
export KUBECONFIG
k() { kubectl --context "kind-$cluster" --namespace gantry "$@"; }
h() { helm --kube-context "kind-$cluster" --namespace gantry "$@"; }
finish() {
  code=$?
  if [ $code != 0 ]; then
    k get pods,pvc,events || true
    k describe pod gantry-0 | tail -40 || true
    k logs gantry-0 --tail 40 || true
    k logs gantry-0 --previous --tail 40 2> /dev/null || true
    # Once, it was running and its port never opened. Nobody knows why, because nothing kept what it said.
    echo "--- port-forward"
    cat "$work/forward.log" || true
  fi
  kill "${forward:-}" 2> /dev/null || true
  kind delete cluster --name "$cluster" > /dev/null 2>&1 || true
  rm -rf "$work"
  exit $code
}
trap finish EXIT

kind create cluster --name "$cluster" --kubeconfig "$KUBECONFIG" --wait 120s
kind load docker-image "$image" --name "$cluster"

# The namespace refuses pods that do not follow the strictest standard for pods.
kubectl --context "kind-$cluster" apply -f - <<'YAML'
apiVersion: v1
kind: Namespace
metadata:
  name: gantry
  labels: { pod-security.kubernetes.io/enforce: restricted }
---
# Unlike the default of kind, volumes of this class get the group of the pod, as those of a cloud do.
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: disk
  annotations: { defaultVolumeType: local }
provisioner: rancher.io/local-path
volumeBindingMode: WaitForFirstConsumer
YAML
password=a-password-for-the-test
k create secret generic gantry --from-literal=GANTRY_ADMIN_PASSWORD=$password
openssl rand -hex 32 > "$work/master.key"
openssl genpkey -algorithm ed25519 -out "$work/signing.pem"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout "$work/tls.key" -out "$work/tls.crt" 2> /dev/null
k create secret generic gantry-keys --from-file="$work/master.key" --from-file="$work/signing.pem"
k create secret tls gantry-tls --cert="$work/tls.crt" --key="$work/tls.key"

use() { # use <scheme> [option for curl]...: sign in through the Service
  scheme=$1
  shift
  # Not with k: then the shell around it would get the signal below, and not kubectl.
  kubectl --context "kind-$cluster" -n gantry port-forward service/gantry 18443:8080 > "$work/forward.log" 2>&1 &
  forward=$!
  ready=0
  for _ in $(seq 30); do
    if curl -fs "$@" "$scheme://localhost:18443/healthz" > /dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  if [ "$ready" -ne 1 ]; then
    echo "port-forward to service/gantry did not become ready" >&2
    return 1
  fi
  sh "$here/smoke.sh" "$scheme://localhost:18443" $password "$@"
  kill $forward
  wait $forward 2> /dev/null || true
}
cat > "$work/values.yaml" <<YAML
image: { repository: "${image%:*}", tag: "${image##*:}", pullPolicy: Never }
existingSecret: gantry
persistence: { size: 1Gi, storageClass: disk }
resources: { requests: { cpu: 100m, memory: 256Mi } }
YAML

upgrade() { h upgrade gantry "$chart" -f "$work/values.yaml" --wait --timeout 3m "$@" > /dev/null; }
check_pod_env() { # check_pod_env <NAME=VALUE>...
  env_out=$(k get pod gantry-0 -o jsonpath='{range .spec.containers[0].env[*]}{.name}={.value}{"\n"}{end}')
  for pair in "$@"; do
    printf '%s\n' "$env_out" | grep -qx "$pair" || {
      echo "expected pod env $pair, got:" >&2
      printf '%s\n' "$env_out" >&2
      exit 1
    }
  done
}

echo "--- a wrong setting, repaired by an upgrade"
h install gantry "$chart" -f "$work/values.yaml" --set settings.GANTRY_CLASSIFICATION_PRESET=wrong > /dev/null
# Wait for the StatefulSet controller to create the pod and for WaitForFirstConsumer PVC binding.
pod_created=0
for _ in $(seq 90); do
  if k get pod gantry-0 > /dev/null 2>&1; then
    pod_created=1
    break
  fi
  sleep 1
done
if [ "$pod_created" -ne 1 ]; then
  echo "pod/gantry-0 was not created within 90s" >&2
  exit 1
fi
k wait pvc/gantry-data --for=jsonpath='{.status.phase}'=Bound --timeout=120s
restarted=0
for _ in $(seq 120); do
  restarts=$(k get pod gantry-0 -o jsonpath='{.status.containerStatuses[0].restartCount}' 2> /dev/null || true)
  case "$restarts" in
    ''|*[!0-9]*) ;;
    *)
      if [ "$restarts" -ge 1 ]; then
        restarted=1
        break
      fi
      ;;
  esac
  sleep 1
done
if [ "$restarted" -ne 1 ]; then
  echo "pod/gantry-0 did not restart on invalid setting within 120s" >&2
  exit 1
fi
upgrade
use http
k get networkpolicy gantry -o jsonpath='{.spec.ingress[*].ports[*].port}' | grep -qx 'http'
if [ -n "$(k get networkpolicy gantry -o jsonpath='{.spec.ingress[*].from}')" ]; then
  echo "default NetworkPolicy unexpectedly restricts ingress peers" >&2
  exit 1
fi
check_pod_env GANTRY_HTTP_PEER_POLICY=open GANTRY_ICAP_PEER_POLICY= GANTRY_SMTP_PEER_POLICY=
k exec gantry-0 -- /usr/local/bin/gantry --sandbox-selftest | grep '"seccomp_supported":true' > /dev/null

echo "--- an image that does not exist, repaired by a rollback"
if h upgrade gantry "$chart" -f "$work/values.yaml" --set image.tag=missing --wait --timeout 20s > /dev/null 2>&1; then exit 1; fi
h rollback gantry 2 --wait --timeout 2m
use http

echo "--- removed, and installed again on the same volume with everything turned on"
h uninstall gantry --wait
k get pvc gantry-data
cat >> "$work/values.yaml" <<'YAML'
publicUrl: https://localhost
tls: { existingSecret: gantry-tls }
keys: { existingSecret: gantry-keys }
icap: { enabled: true }
smtp: { enabled: true }
ingress: { enabled: true, tlsSecret: gantry-tls }
settings: { GANTRY_SMTP_UPSTREAM: "mail:25", GANTRY_SMTP_ALLOWED_DOMAINS: agency.example, GANTRY_API_RATE_LIMIT_RPM: 1000000 }
YAML
h install gantry "$chart" -f "$work/values.yaml" --wait --timeout 3m > /dev/null
use https --cacert "$work/tls.crt"
k get networkpolicy gantry -o jsonpath='{.spec.ingress[*].ports[*].port}' | grep -qx 'http icap smtp'
if [ -n "$(k get networkpolicy gantry -o jsonpath='{.spec.ingress[*].from}')" ]; then
  echo "open NetworkPolicy unexpectedly restricts ingress peers" >&2
  exit 1
fi
check_pod_env GANTRY_HTTP_PEER_POLICY=open GANTRY_ICAP_PEER_POLICY=open GANTRY_SMTP_PEER_POLICY=open

echo "--- network policy peers, restricted by an upgrade"
cat >> "$work/values.yaml" <<'YAML'
networkPolicy:
  from:
    - namespaceSelector:
        matchLabels: { kubernetes.io/metadata.name: ingress-nginx }
  icapFrom:
    - ipBlock: { cidr: 10.20.0.10/32 }
  smtpFrom:
    - ipBlock: { cidr: 10.20.0.20/32 }
YAML
upgrade
check_pod_env GANTRY_HTTP_PEER_POLICY=network_policy GANTRY_ICAP_PEER_POLICY=network_policy GANTRY_SMTP_PEER_POLICY=network_policy
k get networkpolicy gantry -o jsonpath='{.spec.ingress[0].ports[0].port} {.spec.ingress[0].from}' | grep -q '^http .*ingress-nginx'
k get networkpolicy gantry -o jsonpath='{.spec.ingress[1].ports[0].port} {.spec.ingress[1].from}' | grep -q '^icap .*10\.20\.0\.10/32'
k get networkpolicy gantry -o jsonpath='{.spec.ingress[2].ports[0].port} {.spec.ingress[2].from}' | grep -q '^smtp .*10\.20\.0\.20/32'
use https --cacert "$work/tls.crt"

echo "--- backups, turned on later"
echo 'backup: { enabled: true, size: 1Gi, storageClass: disk }' >> "$work/values.yaml"
upgrade
use https --cacert "$work/tls.crt"
# There is no antivirus here, and Gantry says so.
k logs gantry-0 | grep '"level":"ERROR"' | grep -q "no antivirus is set up"
if k logs gantry-0 | grep '"level":"ERROR"' | grep -v "no antivirus is set up"; then exit 1; fi
backup=$(k exec gantry-0 -- /usr/local/bin/gantry --backup /backups/gantry 2>&1 | sed -n 's|^Backed up to /backups/gantry/||p')
[ -n "$backup" ]

restore_to() { # restore_to <new claim>: as docs/KUBERNETES.md says
  sed -e "s|/NAME |/$backup |" -e "s|image: [^ ]*|image: $image|" -e 's|storage: 50Gi|storage: 1Gi|' \
    -e "s|gantry-data-NEW|$1|" \
    -e 's|# storageClassName: *<-.*|storageClassName: disk|' "$here/../kubernetes-restore.yaml" | k apply -f -
  for _ in $(seq 60); do k get pod gantry-restore -o jsonpath='{.status.phase}' | grep -E 'Succeeded|Failed' && break; sleep 2; done
  k logs gantry-restore
  k get pod gantry-restore -o jsonpath='{.status.phase}' | grep -x Succeeded
  k delete pod gantry-restore
}
uses_claim() { k get pod gantry-0 -o jsonpath='{.spec.volumes[*].persistentVolumeClaim.claimName}' | tr ' ' '\n' | grep -qx "$1"; }

echo "--- a backup, restored next to the old volume"
upgrade --set stopped=true
k wait pod/gantry-0 --for=delete --timeout=90s
# Whoever forgets to choose a name gets no volume, and not one that is in use.
if k apply --dry-run=server -f "$here/../kubernetes-restore.yaml" > /dev/null 2>&1; then
  echo "the restore went on without a name for its volume" >&2
  exit 1
fi
restore_to gantry-data-first
upgrade --set persistence.existingClaim=gantry-data-first
use https --cacert "$work/tls.crt"
uses_claim gantry-data-first

echo "--- restored once more: the volume that Gantry lives on now stays"
live=$(k get pvc gantry-data-first -o jsonpath='{.metadata.uid}')
upgrade --set persistence.existingClaim=gantry-data-first --set stopped=true
k wait pod/gantry-0 --for=delete --timeout=90s
restore_to gantry-data-second
upgrade --set persistence.existingClaim=gantry-data-second
use https --cacert "$work/tls.crt"
uses_claim gantry-data-second
[ "$(k get pvc gantry-data-first -o jsonpath='{.metadata.uid}')" = "$live" ]
k get pvc gantry-data gantry-data-first gantry-data-second gantry-backups
echo "The chart works"
