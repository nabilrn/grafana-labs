# Private Akamai SIEM dashboard (Ubuntu / Podman)

Additive deployment profile; original HTTP DataStream stack is unchanged. No AWS resource creation or changes. Do not commit actual company logs, credentials, endpoint names or internal network details to this public repository.

## Requirements

* Podman, podman-compose, Python 3.
* Existing general-purpose S3 bucket collecting Akamai SIEM NDJSON (plain or gzip), region and approved read-only Access Key / Secret Key. Temporary credentials also require a session token.
* IAM: s3:ListBucket on bucket (approved prefix if restricted), s3:GetObject on the authorized objects, kms:Decrypt if SSE-KMS. No SQS, SNS, bucket notification, delete, write, or public ingress permission.
* Outbound HTTPS 443 to S3 and approved registries/package/dataset sources. Grafana defaults to loopback; use approved private network access.

## Deploy (run from repository root)

```bash
git pull --ff-only
cd siem
umask 077
cp -n .env.example .env
chmod 600 .env
nano .env
podman-compose up -d loki grafana
python3 refresh-asn.py
podman-compose run --rm --no-deps vector validate --no-environment /etc/vector/vector.yaml
podman-compose build s3-poller
podman-compose up -d vector s3-poller
podman-compose ps
podman-compose logs --tail=50 s3-poller
```

Fill S3_BUCKET (bucket name only), AWS_REGION, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and GRAFANA_ADMIN_PASSWORD. Set AWS_SESSION_TOKEN for temporary credentials. S3_PREFIX may be blank for flat keys or set to an approved common prefix. The old SIEM_SQS_QUEUE_URL is obsolete and ignored. Grafana bind IP is configurable; do not expose publicly. Do not share .env or Compose config output. Grafana is provisioned automatically at http://127.0.0.1:3000 by default. Existing Grafana volume passwords are not automatically reset.

## Discovery and recovery

Akamai delivery may be configured for 30 seconds; this is independent of polling. S3 ListObjectsV2 lists general-purpose bucket keys in lexicographic order, not by LastModified. Flat uploader-prefixed keys cannot be safely polled using a global newest timestamp cursor. The poller streams up to 1,000 metadata entries per request, persists the current lexical cursor in SQLite, filters LastModified, and queues only unseen object identities (key + ETag). Every completed discovery sweep restarts after S3_POLL_INTERVAL (default 30s), with a 5-minute overlap from the sweep start to rediscover objects inserted behind the cursor. No historical object contents are downloaded outside the initial 15-minute lookback by default. The state volume survives restarts, and a separate delivery worker avoids blocking discovery. Set a narrower existing prefix if one is available. Page delay defaults to 0.25s; full metadata sweeps are still necessary on flat keys, and duration/list request costs grow with object count. The 30s poll setting is not an end-to-end latency guarantee.

The collector downloads only pending objects, checks ETag, accepts gzip/plain NDJSON, sends bounded batches over the internal network to Vector and marks a whole object done after HTTP success for every batch. Vector sink acknowledgements and disk buffering are enabled. No exactly-once guarantee: partial delivery, crashes, or downstream acknowledgement limitations can cause duplicates. Failed objects remain queued with bounded retry delay; inspect logs for permission, size or corruption errors. Limits: 32 MiB compressed, 128 MiB expanded, 256 KiB per record. Assumes immutable Akamai objects. Loki may reject events outside its old/out-of-order acceptance limits; the poller does not rewrite timestamps. Never delete the checkpoint volume to troubleshoot. If bucket or prefix changes, use a separate state volume. No historical full backfill by default.

## Dashboard and ASN

Eight native panels, no Stat/Text cards and no plugins; default 15m, refresh 30s, Loki retention 7d. Throughput by WAF action, geography, top 3 applications, IP/ASN owner and country, primary WAF rule, route family, event explorer and p95 delivery lag. Source IP country differs from ASN registration country. Only approved normalized fields are retained; arbitrary paths, raw headers and query strings are redacted. Unknown ASN classifications remain unknown. Primary-rule rankings count only the first decoded rule. No total application traffic or attack success inferred. Geomap uses country centroids, external tiles may require approval. Long time ranges can still hit Loki limits.

ASN lookup is local using ipverse/as-metadata (CC0). Refresh with python3 refresh-asn.py, then restart only Vector. If GitHub access is restricted use --input /path/to/approved/as.json. No source IP is sent to enrichment providers. Monitor discovery duration, listed/new/pending counts and delivery failures with poller logs. The pipeline does not install system boot units automatically.

Tests: from siem/poller, python3 -m unittest -v uses synthetic S3 data only. Vector parser tests use the synthetic enrichment CSV in a separate checkout (do not replace production enrichment data).

References: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html ; https://vector.dev/docs/reference/configuration/sources/http_server/ ; https://github.com/ipverse/as-metadata
