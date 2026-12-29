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
refuses 'needs settings.GANTRY_SMTP_UPSTREAM' --set existingSecret=s --set smtp.enabled=true
refuses 'needs settings.GANTRY_SMTP_ALLOWED_DOMAINS' --set existingSecret=s --set smtp.enabled=true --set settings.GANTRY_SMTP_UPSTREAM=mail:25
refuses 'needs publicUrl' --set existingSecret=s --set ingress.enabled=true
refuses 'accessModes' --set existingSecret=s --set 'persistence.accessModes={ReadWriteMany}'
refuses 'replicas' --set existingSecret=s --set replicas=2
chart --set existingSecret=s --set settings.GANTRY_API_RATE_LIMIT_RPM=1000000 | grep -qx ' *value: "1000000"'
echo "The chart and the scripts are in order"
