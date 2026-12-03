# Private Akamai SIEM dashboard (Ubuntu / Podman)

This is an additive deployment profile. The repository's original HTTP DataStream stack is unchanged. Do not copy actual company logs, credentials, endpoint names or internal network details into this public repository.

## Prerequisites

* Podman and a Compose provider (`podman compose version`); Python 3.
* An approved private S3 bucket already collecting Akamai SIEM NDJSON, plus a **dedicated Standard SQS queue for this dashboard**, in the bucket's region. Never consume the existing SIEM queue.
* Direct S3 ObjectCreated notifications to the dashboard queue, or an approved SNS fan-out with raw message delivery. Preserve all existing bucket notification rules; S3 rejects overlapping direct notification filters. Coordinate a compatible fan-out design with AWS owners if filters overlap. No AWS changes are performed by these files.
* IAM: S3 GetObject (only the approved prefix), SQS ReceiveMessage/DeleteMessage/ChangeMessageVisibility/GetQueueAttributes (only the dedicated queue), and KMS Decrypt if SSE-KMS is used. Use approved short-lived credentials and rotate them before expiration. Do not use the SIEM consumer's credentials.
* Outbound HTTPS 443 to S3/SQS. No public ingress or tunnel. Set a private Grafana bind IP only after network authorization; default is loopback. Loki has no published port.

## Prepare and start

```bash
cd siem
umask 077
cp .env.example .env
chmod 600 .env
nano .env
python3 refresh-asn.py
podman compose config --quiet
podman compose run --rm --no-deps vector validate --no-environment /etc/vector/vector.yaml
podman compose up -d
podman compose ps
podman compose logs --tail=50 vector
```

Populate the dedicated queue URL, credentials and a strong Grafana admin password in .env. Do not share `podman compose config` output (it includes secrets). When GitHub access is restricted, transfer an approved ipverse as.json snapshot and use `python3 refresh-asn.py --input /path/to/as.json`. The dataset is CC0, and lookup never transmits source IPs. Update daily if desired using a scheduled command with approved egress; after a successful refresh run `podman compose restart vector`. No schedule is installed automatically.

Grafana is provisioned automatically; default address http://127.0.0.1:3000 (use approved SSH forwarding or set GRAFANA_BIND_IP to a private interface). Grafana password is applied on first boot; existing volume credentials are not reset automatically. Geomap country lookup uses country centroids; external map tiles may require approved access from the browser. No plugins, no Stat/Text cards.

## Data and operational limits

Eight panels: event throughput (rolling 1m EPS), source geography, target applications, source intelligence (IP, ASN owner, ASN registration country, source country, category), primary rule, redacted route family, event explorer, p95 delivery lag. Top 3 instant rankings; default 15m, refresh 30s; Loki retention 7d. Names and classifications come from ipverse/as-metadata; unknown values remain unknown. Country/city from Akamai is separate from ASN registration. Raw headers, query strings, arbitrary paths and rule payloads are not retained. Source IP, hostname and request IDs remain sensitive inside Grafana; limit access. Rule ranking counts only the first decoded rule, not all rule hits. Full raw data remains in S3.

SQS is at-least-once; duplicates remain possible, no historical backfill and no exactly-once guarantee. Queue must be dedicated and configured with an appropriate DLQ, retention and alarm. Vector acknowledgements are enabled; unsuccessful messages are not deliberately deleted. Loki may reject old events outside its acceptance window. Verify with live sample before changing retention or replaying data. Monitor SQS age/depth via AWS and Vector logs; p95 event lag alone does not prove health. Long time ranges can still hit Loki series/time limits; use narrow filters. No total traffic, attack success or availability inferred from WAF events. This profile does not install system boot units; set up approved Podman systemd/Quadlet startup if needed.

## Local parser test

Use a separate checkout with the synthetic lookup CSV and placeholder queue, not on a running deployment:

```bash
cp enrichment/asn.example.csv enrichment/asn.csv
cp .env.example .env
# Set synthetic queue URL and test-only password in .env
podman compose run --rm --no-deps vector test /etc/vector/vector.yaml
```

Sources: https://github.com/ipverse/as-metadata (CC0); https://vector.dev/docs/reference/configuration/sources/aws_s3/; https://grafana.com/docs/grafana/latest/visualizations/panels-visualizations/visualizations/geomap/
