#!/bin/sh
# Checks the chart and scripts without a cluster. Needs helm and shellcheck.
set -eu
cd "$(dirname "$0")"

version=$(sed -n 's/^version = "\(.*\)"/\1/p' ../Cargo.toml | head -1)
if ! grep -qx "version: $version" helm/gantry/Chart.yaml || ! grep -qx "appVersion: \"$version\"" helm/gantry/Chart.yaml; then
  echo "helm/gantry/Chart.yaml does not have version $version, which Cargo.toml has" >&2
  exit 1
fi
shellcheck ./*.sh test/*.sh

chart() { helm template gantry helm/gantry "$@" 2>&1; }
notes() {
  raw=$(helm install gantry helm/gantry --dry-run=client "$@" 2>&1) || {
    echo "helm install --dry-run=client failed for $*: $raw" >&2
    return 1
  }
  printf '%s\n' "$raw" | sed -n '/^NOTES:/,$p'
}
assert_contains() { # assert_contains <label> <text> <substring>
  case $2 in
    *"$3"*) ;;
    *) echo "$1: expected to contain: $3" >&2; printf '%s\n' "$2" >&2; exit 1 ;;
  esac
}
assert_not_contains() { # assert_not_contains <label> <text> <substring>
  case $2 in
    *"$3"*) echo "$1: did not expect to contain: $3" >&2; printf '%s\n' "$2" >&2; exit 1 ;;
  esac
}
has_env() { # has_env <yaml> <NAME> <VALUE>
  printf '%s\n' "$1" | awk -v k="$2" -v v="\"$3\"" '
    $1 == "-" && $2 == "name:" && $3 == k { want = 1; next }
    want { if ($1 == "value:" && $2 == v) ok = 1; want = 0 }
    END { exit(ok ? 0 : 1) }
  ' || { echo "Expected env $2=\"$3\"" >&2; exit 1; }
}
refuses() { # refuses <what it says> <option>...
  says=$1
  shift
  if out=$(chart "$@"); then echo "The chart accepts $*" >&2; exit 1; fi
  case $out in *"$says"*) ;; *) echo "The chart refuses $* with: $out" >&2; exit 1 ;; esac
}
helm lint --strict --quiet helm/gantry --set existingSecret=s
chart --set existingSecret=s > /dev/null
refuses 'existingSecret is missing'
refuses 'put it into the Secret' --set existingSecret=s --set settings.GANTRY_ADMIN_PASSWORD=x
refuses 'put it into the Secret' --set existingSecret=s --set settings.GANTRY_VT_API_KEY=x
refuses 'put it into the Secret' --set existingSecret=s --set settings.GANTRY_MFT_PARTNER=x
refuses 'put it into the Secret' --set existingSecret=s --set settings.GANTRY_NOTIFY_WEBHOOK_URL=https://x/y
refuses 'use keys.existingSecret' --set existingSecret=s --set settings.GANTRY_ENCRYPT_AT_REST=true
refuses 'has a password in it' --set existingSecret=s --set settings.GANTRY_OUTBOUND_PROXY=http://me:pw@proxy:8080
refuses 'the chart sets this itself' --set existingSecret=s --set settings.GANTRY_DATA_DIR=/elsewhere
refuses 'Use icap.enabled instead. Gantry then listens on port 1344' --set existingSecret=s --set settings.GANTRY_ICAP_BIND=0.0.0.0:1344
refuses 'Use smtp.enabled instead. Gantry then listens on port 2525' --set existingSecret=s --set settings.GANTRY_SMTP_BIND=0.0.0.0:2525
refuses 'the chart sets this itself' --set existingSecret=s --set settings.GANTRY_HTTP_PEER_POLICY=network_policy
refuses 'the chart sets this itself' --set existingSecret=s --set settings.GANTRY_ICAP_PEER_POLICY=network_policy
refuses 'the chart sets this itself' --set existingSecret=s --set icap.enabled=true --set settings.GANTRY_ICAP_PEER_POLICY=network_policy
refuses 'the chart sets this itself' --set existingSecret=s --set settings.GANTRY_SMTP_PEER_POLICY=network_policy
refuses 'the chart sets this itself' --set existingSecret=s --set smtp.enabled=true --set settings.GANTRY_SMTP_UPSTREAM=mail:25 --set settings.GANTRY_SMTP_ALLOWED_DOMAINS=agency.example --set settings.GANTRY_SMTP_PEER_POLICY=network_policy
refuses 'additional properties' --set existingSecret=s --set-json 'networkPolicy.from=[{"bogusKey":true}]'
refuses 'needs settings.GANTRY_SMTP_UPSTREAM' --set existingSecret=s --set smtp.enabled=true
refuses 'needs settings.GANTRY_SMTP_ALLOWED_DOMAINS' --set existingSecret=s --set smtp.enabled=true --set settings.GANTRY_SMTP_UPSTREAM=mail:25
refuses 'needs publicUrl' --set existingSecret=s --set ingress.enabled=true
refuses 'accessModes' --set existingSecret=s --set 'persistence.accessModes={ReadWriteMany}'
refuses 'replicas' --set existingSecret=s --set replicas=2
chart --set existingSecret=s --set settings.GANTRY_API_RATE_LIMIT_RPM=1000000 | grep -qx ' *value: "1000000"'

# Default values: HTTP is open, ICAP and SMTP are disabled and not falsely warned about.
default_manifest=$(chart --set existingSecret=s)
default_notes=$(notes --set existingSecret=s)
default_np=$(chart --set existingSecret=s --show-only templates/networkpolicy.yaml)
assert_contains "default NOTES" "$default_notes" "Every client that can reach the HTTP port can connect to the console and API"
assert_contains "default NOTES" "$default_notes" "networkPolicy.from"
assert_contains "default NOTES" "$default_notes" "ICAP (web proxy gateway): off in this chart. A gateway set in the Secret is not shown here."
assert_contains "default NOTES" "$default_notes" "SMTP (mail gateway): off in this chart. A gateway set in the Secret is not shown here."
assert_not_contains "default NOTES" "$default_notes" "ICAP port"
assert_not_contains "default NOTES" "$default_notes" "icapFrom"
assert_not_contains "default NOTES" "$default_notes" "SMTP port"
assert_not_contains "default NOTES" "$default_notes" "smtpFrom"
has_env "$default_manifest" GANTRY_HTTP_PEER_POLICY open
has_env "$default_manifest" GANTRY_ICAP_PEER_POLICY ""
has_env "$default_manifest" GANTRY_SMTP_PEER_POLICY ""
# A gateway that existingSecret turns on must not be switched off without a word by an upgrade.
assert_not_contains "default manifest" "$default_manifest" "GANTRY_ICAP_BIND"
assert_not_contains "default manifest" "$default_manifest" "GANTRY_SMTP_BIND"
assert_contains "default NetworkPolicy" "$default_np" "kind: NetworkPolicy"
assert_contains "default NetworkPolicy" "$default_np" "port: http"
assert_not_contains "default NetworkPolicy" "$default_np" "from:"

# ICAP and SMTP enabled with empty peer lists: all three services report open and warn.
open_all_manifest=$(chart --set existingSecret=s \
  --set icap.enabled=true --set smtp.enabled=true \
  --set settings.GANTRY_SMTP_UPSTREAM=mail:25 --set settings.GANTRY_SMTP_ALLOWED_DOMAINS=agency.example)
open_all_notes=$(notes --set existingSecret=s \
  --set icap.enabled=true --set smtp.enabled=true \
  --set settings.GANTRY_SMTP_UPSTREAM=mail:25 --set settings.GANTRY_SMTP_ALLOWED_DOMAINS=agency.example)
assert_contains "open all NOTES" "$open_all_notes" "Every client that can reach the HTTP port can connect to the console and API"
assert_contains "open all NOTES" "$open_all_notes" "networkPolicy.from"
assert_contains "open all NOTES" "$open_all_notes" "Every client that can reach the ICAP port can use it without signing in"
assert_contains "open all NOTES" "$open_all_notes" "networkPolicy.icapFrom"
assert_contains "open all NOTES" "$open_all_notes" "Every client that can reach the SMTP port can send mail to the gateway without signing in"
assert_contains "open all NOTES" "$open_all_notes" "networkPolicy.smtpFrom"
has_env "$open_all_manifest" GANTRY_HTTP_PEER_POLICY open
has_env "$open_all_manifest" GANTRY_ICAP_PEER_POLICY open
has_env "$open_all_manifest" GANTRY_SMTP_PEER_POLICY open

# networkPolicy.enabled=false with all three enabled: policy_disabled wins and no NetworkPolicy is rendered.
disabled_manifest=$(chart --set existingSecret=s \
  --set networkPolicy.enabled=false --set icap.enabled=true --set smtp.enabled=true \
  --set settings.GANTRY_SMTP_UPSTREAM=mail:25 --set settings.GANTRY_SMTP_ALLOWED_DOMAINS=agency.example \
  --set-json 'networkPolicy.from=[{"ipBlock":{"cidr":"10.20.0.1/32"}}]')
disabled_notes=$(notes --set existingSecret=s \
  --set networkPolicy.enabled=false --set icap.enabled=true --set smtp.enabled=true \
  --set settings.GANTRY_SMTP_UPSTREAM=mail:25 --set settings.GANTRY_SMTP_ALLOWED_DOMAINS=agency.example \
  --set-json 'networkPolicy.from=[{"ipBlock":{"cidr":"10.20.0.1/32"}}]')
assert_contains "disabled NOTES" "$disabled_notes" "networkPolicy.enabled is false"
assert_contains "disabled NOTES" "$disabled_notes" "HTTP, ICAP (without signing in), and SMTP (without signing in)"
assert_contains "disabled NOTES" "$disabled_notes" "networkPolicy.from, networkPolicy.icapFrom, and networkPolicy.smtpFrom"
has_env "$disabled_manifest" GANTRY_HTTP_PEER_POLICY policy_disabled
has_env "$disabled_manifest" GANTRY_ICAP_PEER_POLICY policy_disabled
has_env "$disabled_manifest" GANTRY_SMTP_PEER_POLICY policy_disabled
assert_not_contains "disabled manifest" "$disabled_manifest" "kind: NetworkPolicy"

# Restricted peers on all three services: exact counts, CNI reminder, no open warnings, from: on all ports.
restricted_manifest=$(chart --set existingSecret=s \
  --set icap.enabled=true --set smtp.enabled=true \
  --set settings.GANTRY_SMTP_UPSTREAM=mail:25 --set settings.GANTRY_SMTP_ALLOWED_DOMAINS=agency.example \
  --set-json 'networkPolicy.from=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"ingress-nginx"}}}]' \
  --set-json 'networkPolicy.icapFrom=[{"ipBlock":{"cidr":"10.20.0.10/32"}}]' \
  --set-json 'networkPolicy.smtpFrom=[{"ipBlock":{"cidr":"10.20.0.20/32"}},{"ipBlock":{"cidr":"10.20.0.21/32"}}]')
restricted_notes=$(notes --set existingSecret=s \
  --set icap.enabled=true --set smtp.enabled=true \
  --set settings.GANTRY_SMTP_UPSTREAM=mail:25 --set settings.GANTRY_SMTP_ALLOWED_DOMAINS=agency.example \
  --set-json 'networkPolicy.from=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"ingress-nginx"}}}]' \
  --set-json 'networkPolicy.icapFrom=[{"ipBlock":{"cidr":"10.20.0.10/32"}}]' \
  --set-json 'networkPolicy.smtpFrom=[{"ipBlock":{"cidr":"10.20.0.20/32"}},{"ipBlock":{"cidr":"10.20.0.21/32"}}]')
restricted_np=$(chart --set existingSecret=s \
  --set icap.enabled=true --set smtp.enabled=true \
  --set settings.GANTRY_SMTP_UPSTREAM=mail:25 --set settings.GANTRY_SMTP_ALLOWED_DOMAINS=agency.example \
  --set-json 'networkPolicy.from=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"ingress-nginx"}}}]' \
  --set-json 'networkPolicy.icapFrom=[{"ipBlock":{"cidr":"10.20.0.10/32"}}]' \
  --set-json 'networkPolicy.smtpFrom=[{"ipBlock":{"cidr":"10.20.0.20/32"}},{"ipBlock":{"cidr":"10.20.0.21/32"}}]' \
  --show-only templates/networkpolicy.yaml)
assert_contains "restricted NOTES" "$restricted_notes" "1 NetworkPolicy peer rule in networkPolicy.from"
assert_contains "restricted NOTES" "$restricted_notes" "1 NetworkPolicy peer rule in networkPolicy.icapFrom"
assert_contains "restricted NOTES" "$restricted_notes" "2 NetworkPolicy peer rules in networkPolicy.smtpFrom"
assert_contains "restricted NOTES" "$restricted_notes" "Calico or"
assert_contains "restricted NOTES" "$restricted_notes" "does not check how wide the rules are"
assert_not_contains "restricted NOTES" "$restricted_notes" "off in this chart"
assert_not_contains "restricted NOTES" "$restricted_notes" "Every client that can reach"
assert_not_contains "restricted NOTES" "$restricted_notes" "wildcard peer rule"
assert_not_contains "restricted NOTES" "$restricted_notes" "networkPolicy.enabled is false"
has_env "$restricted_manifest" GANTRY_HTTP_PEER_POLICY network_policy
has_env "$restricted_manifest" GANTRY_ICAP_PEER_POLICY network_policy
has_env "$restricted_manifest" GANTRY_SMTP_PEER_POLICY network_policy
assert_contains "restricted NetworkPolicy" "$restricted_np" "port: http"
assert_contains "restricted NetworkPolicy" "$restricted_np" "port: icap"
assert_contains "restricted NetworkPolicy" "$restricted_np" "port: smtp"
assert_contains "restricted NetworkPolicy" "$restricted_np" "ingress-nginx"
assert_contains "restricted NetworkPolicy" "$restricted_np" "10.20.0.10/32"
assert_contains "restricted NetworkPolicy" "$restricted_np" "10.20.0.20/32"
assert_contains "restricted NetworkPolicy" "$restricted_np" "10.20.0.21/32"
from_count=$(printf '%s\n' "$restricted_np" | grep -c '^      from:$')
if [ "$from_count" -ne 3 ]; then
  echo "Expected 3 ingress from: sections in NetworkPolicy, got $from_count" >&2
  exit 1
fi

# Wildcard peers (/0 CIDR even with except, IPv6 ::/0, empty namespaceSelector): flagged as unrestricted_rule.
wildcard_manifest=$(chart --set existingSecret=s \
  --set icap.enabled=true --set smtp.enabled=true \
  --set settings.GANTRY_SMTP_UPSTREAM=mail:25 --set settings.GANTRY_SMTP_ALLOWED_DOMAINS=agency.example \
  --set-json 'networkPolicy.from=[{"ipBlock":{"cidr":"10.20.0.1/32"}},{"ipBlock":{"cidr":"0.0.0.0/0","except":["169.254.169.254/32"]}}]' \
  --set-json 'networkPolicy.icapFrom=[{"namespaceSelector":{}}]' \
  --set-json 'networkPolicy.smtpFrom=[{"ipBlock":{"cidr":"::/0"}}]')
wildcard_notes=$(notes --set existingSecret=s \
  --set icap.enabled=true --set smtp.enabled=true \
  --set settings.GANTRY_SMTP_UPSTREAM=mail:25 --set settings.GANTRY_SMTP_ALLOWED_DOMAINS=agency.example \
  --set-json 'networkPolicy.from=[{"ipBlock":{"cidr":"10.20.0.1/32"}},{"ipBlock":{"cidr":"0.0.0.0/0","except":["169.254.169.254/32"]}}]' \
  --set-json 'networkPolicy.icapFrom=[{"namespaceSelector":{}}]' \
  --set-json 'networkPolicy.smtpFrom=[{"ipBlock":{"cidr":"::/0"}}]')
assert_contains "wildcard NOTES" "$wildcard_notes" "networkPolicy.from contains a wildcard peer rule"
assert_contains "wildcard NOTES" "$wildcard_notes" "leaves the HTTP port open"
assert_contains "wildcard NOTES" "$wildcard_notes" "networkPolicy.icapFrom contains a wildcard peer rule"
assert_contains "wildcard NOTES" "$wildcard_notes" "leaves the ICAP port open without signing in"
assert_contains "wildcard NOTES" "$wildcard_notes" "networkPolicy.smtpFrom contains a wildcard peer rule"
assert_contains "wildcard NOTES" "$wildcard_notes" "leaves the SMTP port open without signing in"
has_env "$wildcard_manifest" GANTRY_HTTP_PEER_POLICY unrestricted_rule
has_env "$wildcard_manifest" GANTRY_ICAP_PEER_POLICY unrestricted_rule
has_env "$wildcard_manifest" GANTRY_SMTP_PEER_POLICY unrestricted_rule

# Additional selector and CIDR edge cases: empty namespaceSelector (with or without podSelector),
# tautological namespaceSelector, split-universe CIDRs, and matchLabels:{} are unrestricted;
# intra-namespace podSelector:{} alone and /20 CIDR are treated as configured peer rules.
edge_ns_pod=$(chart --set existingSecret=s \
  --set-json 'networkPolicy.from=[{"namespaceSelector":{},"podSelector":{}}]')
has_env "$edge_ns_pod" GANTRY_HTTP_PEER_POLICY unrestricted_rule
edge_ns_with_pod_label=$(chart --set existingSecret=s \
  --set-json 'networkPolicy.from=[{"namespaceSelector":{},"podSelector":{"matchLabels":{"app":"proxy"}}}]')
has_env "$edge_ns_with_pod_label" GANTRY_HTTP_PEER_POLICY unrestricted_rule
edge_ns_exists=$(chart --set existingSecret=s \
  --set-json 'networkPolicy.from=[{"namespaceSelector":{"matchExpressions":[{"key":"kubernetes.io/metadata.name","operator":"Exists"}]}}]')
has_env "$edge_ns_exists" GANTRY_HTTP_PEER_POLICY unrestricted_rule
edge_empty_labels=$(chart --set existingSecret=s \
  --set-json 'networkPolicy.from=[{"namespaceSelector":{"matchLabels":{}}}]')
has_env "$edge_empty_labels" GANTRY_HTTP_PEER_POLICY unrestricted_rule
edge_split_v4=$(chart --set existingSecret=s \
  --set-json 'networkPolicy.from=[{"ipBlock":{"cidr":"0.0.0.0/1"}},{"ipBlock":{"cidr":"128.0.0.0/1"}}]')
has_env "$edge_split_v4" GANTRY_HTTP_PEER_POLICY unrestricted_rule
edge_split_v6=$(chart --set existingSecret=s \
  --set-json 'networkPolicy.from=[{"ipBlock":{"cidr":"::/1"}},{"ipBlock":{"cidr":"8000::/1"}}]')
has_env "$edge_split_v6" GANTRY_HTTP_PEER_POLICY unrestricted_rule
# The same halves, written in another way.
edge_split_v4_other=$(chart --set existingSecret=s \
  --set-json 'networkPolicy.from=[{"ipBlock":{"cidr":"10.0.0.0/1"}},{"ipBlock":{"cidr":"192.0.0.0/1"}}]')
has_env "$edge_split_v4_other" GANTRY_HTTP_PEER_POLICY unrestricted_rule
edge_split_v6_other=$(chart --set existingSecret=s \
  --set-json 'networkPolicy.from=[{"ipBlock":{"cidr":"0:0:0:0:0:0:0:0/1"}},{"ipBlock":{"cidr":"8000:0:0:0:0:0:0:0/1"}}]')
has_env "$edge_split_v6_other" GANTRY_HTTP_PEER_POLICY unrestricted_rule
edge_half=$(chart --set existingSecret=s \
  --set-json 'networkPolicy.from=[{"ipBlock":{"cidr":"10.0.0.0/1"}},{"ipBlock":{"cidr":"0.0.0.0/1"}}]')
has_env "$edge_half" GANTRY_HTTP_PEER_POLICY network_policy
# A key with nothing after it is null. Values with one worked before the peers had a schema.
edge_null_labels=$(chart --set existingSecret=s \
  --set-json 'networkPolicy.from=[{"namespaceSelector":{"matchLabels":null}}]')
has_env "$edge_null_labels" GANTRY_HTTP_PEER_POLICY unrestricted_rule
edge_null=$(chart --set existingSecret=s \
  --set-json 'networkPolicy.from=[{"ipBlock":{"cidr":"10.20.0.0/20","except":null},"podSelector":null}]')
has_env "$edge_null" GANTRY_HTTP_PEER_POLICY network_policy
edge_null_block=$(chart --set existingSecret=s \
  --set-json 'networkPolicy.from=[{"ipBlock":null,"podSelector":{}}]')
has_env "$edge_null_block" GANTRY_HTTP_PEER_POLICY network_policy
edge_same_ns=$(chart --set existingSecret=s \
  --set-json 'networkPolicy.from=[{"podSelector":{}}]')
has_env "$edge_same_ns" GANTRY_HTTP_PEER_POLICY network_policy
edge_cidr_20=$(chart --set existingSecret=s \
  --set-json 'networkPolicy.from=[{"ipBlock":{"cidr":"10.20.0.0/20"}}]')
has_env "$edge_cidr_20" GANTRY_HTTP_PEER_POLICY network_policy

# Ingress and LoadBalancer/NodePort notes remind operators that NetworkPolicy does not restrict external clients behind them.
ingress_notes=$(notes --set existingSecret=s --set ingress.enabled=true --set publicUrl=https://gantry.agency.example \
  --set-json 'networkPolicy.from=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"ingress-nginx"}}}]')
assert_contains "ingress NOTES" "$ingress_notes" "not end"
assert_contains "ingress NOTES" "$ingress_notes" "clients behind the Ingress controller"
lb_notes=$(notes --set existingSecret=s --set icap.enabled=true --set icap.service.type=LoadBalancer \
  --set-json 'networkPolicy.icapFrom=[{"ipBlock":{"cidr":"10.20.0.10/32"}}]')
assert_contains "LoadBalancer NOTES" "$lb_notes" "externalTrafficPolicy"

echo "The chart and the scripts are in order"
