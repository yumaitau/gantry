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
  k port-forward service/gantry 18443:8080 > /dev/null &
  forward=$!
  for _ in $(seq 20); do curl -fs "$@" "$scheme://localhost:18443/healthz" > /dev/null && break; sleep 1; done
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

echo "--- the smallest installation"
h install gantry "$chart" -f "$work/values.yaml" --wait --timeout 3m
use http
k exec gantry-0 -- /usr/local/bin/gantry --sandbox-selftest | grep '"seccomp_supported":true' > /dev/null

echo "--- a new pod on the same volume"
k delete pod gantry-0
k rollout status statefulset/gantry --timeout 2m
use http
h uninstall gantry --wait
k get pvc data-gantry-0
k delete pvc data-gantry-0

echo "--- everything turned on"
cat >> "$work/values.yaml" <<'YAML'
publicUrl: https://localhost
tls: { existingSecret: gantry-tls }
keys: { existingSecret: gantry-keys }
icap: { enabled: true }
smtp: { enabled: true }
backup: { enabled: true, size: 1Gi, storageClass: disk }
ingress: { enabled: true, tlsSecret: gantry-tls }
settings: { GANTRY_CLASSIFICATION_PRESET: au_pspf_ism, GANTRY_SMTP_UPSTREAM: "mail:25", GANTRY_API_RATE_LIMIT_RPM: 1000000 }
YAML
h install gantry "$chart" -f "$work/values.yaml" --wait --timeout 3m
use https --cacert "$work/tls.crt"
k logs gantry-0 | grep '"level":"ERROR"' && exit 1

echo "--- a backup, restored into a new volume"
backup=$(k exec gantry-0 -- /usr/local/bin/gantry --backup /backups/gantry 2>&1 | sed -n 's|^Backed up to /backups/gantry/||p')
[ -n "$backup" ]
k scale statefulset/gantry --replicas=0
k wait pod/gantry-0 --for=delete --timeout=90s
k delete pvc data-gantry-0
sed -e "s|/NAME |/$backup |" -e "s|image: [^ ]*|image: $image|" -e 's|storage: 50Gi|storage: 1Gi|' \
  -e 's|# storageClassName: *<-.*|storageClassName: disk|' "$here/../kubernetes-restore.yaml" | k apply -f -
k wait pod/gantry-restore --for=jsonpath='{.status.phase}'=Succeeded --timeout=90s || { k logs gantry-restore; exit 1; }
k delete pod gantry-restore
k scale statefulset/gantry --replicas=1
k rollout status statefulset/gantry --timeout 2m
use https --cacert "$work/tls.crt"
echo "The chart works"
