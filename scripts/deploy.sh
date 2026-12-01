#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
engine="${CONTAINER_ENGINE:-podman}"
bash scripts/init.sh
"$engine" compose -f compose.yaml config --quiet
"$engine" compose -f compose.yaml pull
"$engine" compose -f compose.yaml run --rm --no-deps vector validate --no-environment /etc/vector/vector.yaml
"$engine" compose -f compose.yaml run --rm --no-deps vector test /etc/vector/vector.yaml
proxy_attached=false
if "$engine" inspect dg-vector >/dev/null 2>&1; then
  if "$engine" inspect dg-vector --format '{{range $k, $v := .NetworkSettings.Networks}}{{println $k}}{{end}}' | grep -qx mypaas-routing; then
    proxy_attached=true
  fi
fi
"$engine" compose -f compose.yaml up -d
"$engine" compose -f compose.yaml restart loki vector
if [[ "$proxy_attached" == true ]] || "$engine" network inspect mypaas-routing >/dev/null 2>&1; then
  if ! "$engine" inspect dg-vector --format '{{range $k, $v := .NetworkSettings.Networks}}{{println $k}}{{end}}' | grep -qx mypaas-routing; then
    "$engine" network connect mypaas-routing dg-vector
  fi
fi
if "$engine" inspect dg-grafana >/dev/null 2>&1; then
  if ! "$engine" inspect dg-grafana --format '{{range $k, $v := .NetworkSettings.Networks}}{{println $k}}{{end}}' | grep -qx dg-monitoring; then
    "$engine" network connect dg-monitoring dg-grafana
  fi
fi
bash scripts/check.sh
echo 'Deployment verified. Existing Grafana container and Caddy configuration were not replaced.'
