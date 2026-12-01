# Grafana Labs — Akamai DataStream 2 (WAF)

A standalone synthetic-data lab: Akamai-shaped NDJSON → Vector → Loki → existing Grafana OSS. No Enterprise plugin, Alloy, PostgreSQL, Valkey, or S3 scanning. Does not modify the existing ICT Dashboard or MyPaaS projects.

## Quick start: Debian / rootful Podman

Prerequisites: Podman + working Compose provider, Python 3, curl, Git; ports 13100 and 18686 free on loopback. Existing Grafana container is dg-grafana. Do not run on a production data path without organizational approval.

```bash
git clone https://github.com/nabilrn/grafana-labs.git
cd grafana-labs
bash scripts/check.sh --deploy
```

The script generates a local .env with a random Basic Auth password, validates the config, launches Vector and Loki and executes a synthetic integration test. It does not replace Caddy, cloudflared or Grafana; it only attaches existing dg-grafana to the private monitoring network if present. Image tags are pinned (Vector 0.62.0, Loki 3.7.10); runtime and CI use identical Compose config.

### Connect existing Grafana

```bash
podman network connect dg-monitoring dg-grafana
```

Deployment attaches it automatically when present. If already connected, skip. Open the existing Grafana UI, Connections → Data sources → Add data source → Loki. Set URL to **http://dg-loki:3100**, Save & test. Then Dashboards → New → Import → upload grafana/akamai-waf.json and select that Loki datasource. Default refresh 10 seconds, time range 15 minutes. No Grafana restart is needed. Do not expose Loki through Caddy.

### Send test events again

```bash
bash scripts/check.sh
podman stats --no-stream dg-vector dg-loki dg-grafana
podman compose ps
curl -fsS http://127.0.0.1:13100/ready
```

The smoke test checks invalid auth, wrong path, validation requests, gzip/plain NDJSON, control metadata isolation, applied action versus HTTP status, rule decoding, sanitized diagnostics, original timestamps and query results. All examples use documentation/test IPs and example hosts.

## Architecture and configuration

- Vector HTTP POST receiver: /akamai/waf, container 8686, host loopback 18686. Basic Auth mandatory. UTF-8 JSON objects separated by newlines; gzip requires Content-Encoding: gzip. Arrays and multiline pretty-printed JSON are not accepted as WAF records.
- Loki single binary, TSDB v13, filesystem, 7-day retention, replication factor one, persistent WAL and named volume, container 3100, host loopback 13100. Loki has no built-in authentication, so keep it private.
- Vector disk buffer 512 MiB, one concurrent downstream request, max batch 256 KiB / 1 second. At-least-once intent, not exactly once. Acknowledgements can occur after durable buffer acceptance; crash before fsync, oversized/malformed data and upstream retry exhaustion can still lose records. Invalid schema yields a sanitized diagnostic; control frames are stored as minimal records in a separate control dataset and excluded from WAF queries. No raw quarantine on this personal lab.
- RAM limits: Vector 256 MiB, Loki 1024 MiB; CPU limits 0.5 + 1.0 vCPU. Existing Grafana is separate. Limits are initial guesses, not benchmark results. Monitor OOM, disk, Vector errors and Loki query load. Never use global system prune.
- Loki uses collector receipt time as the stream timestamp to tolerate late batches; original Akamai event time is preserved as event_timestamp and event_epoch. Dashboard rates/counts are by receipt time, not precise edge-event time. Invalid/missing timestamp is flagged. WAF action is derived from appliedAction, not status_code. Encoded rule IDs are URL-decoded then split and Base64-decoded; rule messages/actions are not yet decoded. No request headers, response headers, cookies, query strings, raw ruleData, or request path are retained. Source IP, hostname, ASN, request ID and policy ID remain sensitive; use synthetic data only until approved.
- Labels are only source/dataset/action; IP, ASN and request ID remain in JSON to limit cardinality. A separate CDN Delivery Products parser is available below. No deduplication; replay may inflate counts. No geo coordinates supplied by this schema; country ranking is included, not a fabricated point map.
- No queue/S3 credentials or public ingestion route required for this phase.

## Optional HTTPS ingestion (approved environment only)

Keep the archive stream unchanged. For approved non-sensitive DataStream testing, connect Vector to the proxy routing network if necessary (e.g. podman network connect mypaas-routing dg-vector). ops/Caddyfile.example is a **reference**, not an automatic deployment. Insert the exact host/path via MyPaaS's managed Caddy mechanism, preserve live routes, and use a dedicated Cloudflare hostname/machine authentication policy. Do not reload or replace the active Caddy config blindly. No interactive Access redirects for Akamai; verify machine-to-machine auth, request size limits and endpoint compatibility. Loki must never be externally routed. Set Akamai Custom HTTPS URL to https://<approved-ingest-host>/akamai/waf, Basic auth values from the server's .env, JSON, 30s frequency if supported, and initially compression off. Run validation before enabling a stream. No corporate data on the personal VPS without permission. Do not commit or paste .env or logs containing secrets.

## Operations

```bash
podman compose logs --tail=50
podman stats --no-stream dg-vector dg-loki
podman compose stop
podman compose up -d
```

Use restart policies plus the host Podman restart service or a dedicated systemd/Quadlet unit for reboot persistence, verified locally. Stop/start preserves named volumes. Before compose down, disconnect the external Grafana container from dg-monitoring and any manually attached proxy network if needed; never use down -v on a persistent deployment. Back up volumes during a consistent maintenance window. Retention is time-based, not a disk quota. Monitor filesystem capacity separately.

To update: git pull --ff-only, review changes, then bash scripts/check.sh --deploy. This is a lab, not a production HA architecture. The check script also executes all dashboard metric LogQL expressions against Loki. CI is a Docker Compose synthetic integration test, not proof of Podman, Akamai, or Cloudflare production compatibility. Test outages, restart durability, 1.5/10/50/100 EPS, and actual payload shape separately before enabling real streams.

## References
- https://techdocs.akamai.com/datastream2/reference/security-data-format
- https://techdocs.akamai.com/datastream2/docs/stream-custom-https
- https://vector.dev/docs/reference/configuration/sources/http_server/
- https://vector.dev/docs/reference/configuration/sinks/loki/
- https://grafana.com/docs/loki/latest/operations/storage/retention/

## Delivery Products traffic dashboard

Same authenticated /akamai/waf endpoint, now also accepts flat delivery JSON as dataset=traffic. Import **grafana/akamai-traffic.json** as the single Traffic Command Center dashboard. It now contains the Sankey panel, Geomap and ASN/region tables together. The existing dashboard UID is preserved; overwrite the previous traffic dashboard if prompted. Select Delivery Products, JSON, edge HTTP only (disable midgress and WebSocket logs). Select Request time, HTTP status codes, Request host (required), Request ID, CP code, Stream ID, Request method, Protocol type, Bytes, Country/region, Asnum, Cache status, Cacheable, Turnaround time, Transfer time. Client IP, paths, cookies and headers are not retained for traffic. Use only approved synthetic or non-sensitive traffic on a personal VPS.

Geomap uses Countries gazetteer and instant country counts, reduced to rows. Locations approximate countries, not individual clients. CI tests Loki queries, not browser rendering. Counts/throughput refer to observed records by receipt time; sampling, retries and missing fields affect them. Cache presence is not necessarily cache served. Default refresh 15s.

Upgrade with git pull --ff-only then bash scripts/check.sh --deploy. Vector restarts to load bind-mounted config; previously attached mypaas-routing is preserved. Existing Loki volume and Grafana stay intact. Recheck public endpoint auth before enabling DataStream. No Caddy or Cloudflare changes.

References: https://techdocs.akamai.com/datastream2/docs/data-set-parameters ; https://techdocs.akamai.com/datastream2/v2/reference/log-format ; https://grafana.github.io/loki-workshop/lab2/create-dashboard/

### ASN, regions and flow
Choose State, City, Server country/region and Breadcrumbs where available, plus Midgress traffic and Record Tag if those logs are enabled. Location strings are normalized; ASN is numeric or a colon-separated composite; no organization names are guessed. No city coordinates are invented. Country map remains built-in; city/state/ASN are listed in a combined table. The integrated flow panel requires the NetSage Sankey plugin; CI checks its underlying Loki query, not plugin rendering. Install via Grafana Administration → Plugins and data → Plugins → Sankey Panel (NetSage), or on the existing container run `podman exec dg-grafana grafana cli plugins install netsage-sankey-panel` and `podman restart dg-grafana` if required for plugin discovery. Restart affects only Grafana briefly. No need to redeploy Vector/Loki for a dashboard-only change. The previous standalone akamai-flow.json is no longer needed and is removed from the repository. An already imported standalone dashboard can be left alone or deleted manually after verifying the combined dashboard. WAF remains available as a legacy dashboard and is not required for delivery traffic. Origin observed means a c=o breadcrumb is present, not an independent origin request counter. Cache absence without breadcrumbs remains unknown. Actual origin RPS requires origin access logs. Do not enable production data on an unapproved server.

### Indonesia-only dashboard
The existing UID dg-akamai-traffic now filters **every** panel to client country ID at query time. Logs from other countries remain in Loki. Sankey shows top 100 province/ASN/edge/upstream combinations; totals include all ID records. Missing province/ASN is displayed as unknown. City remains in the ASN table; the Geomap uses 38 reference province points, not client GPS. Source: https://www.listbase.org/en/reference/id-administrative-divisions/ (countries-states-cities-database; April 2026), rounded to 3 decimals with common English aliases. Unmapped names are omitted from the map, not from totals. Edge country can be outside Indonesia. Install NetSage as previously documented. Reimport only akamai-traffic.json, overwrite existing UID. No collector redeploy needed for this dashboard-only update if parser from 3e62178 or newer is already deployed.

### ASN organization and endpoint analytics
A single dashboard now has 24 panels. ASN enrichment uses local CSV from bgp.tools (https://bgp.tools/kb/api), with attribution in the dashboard. The initial file contains ONLY a reserved synthetic fixture; real names require the local database download. Set BGPTOOLS_USER_AGENT to an identifying project name and your contact address according to provider policy, then run python3 scripts/refresh-asn.py. Download at most daily, validate size/schema, retain old file on errors. Restart dg-vector after successful refresh (or run deploy). The full table's memory footprint has not yet been benchmarked. Multi-ASN records retain all reported ASNs rather than count one request multiple times. No request data goes to bgp.tools.

Endpoint analytics uses an exact local allowlist in vector/enrichment/endpoints.csv (ignored by Git). Header host,method,path,endpoint; edit locally using approved route inventory. Host lowercase, method uppercase, path leading slash and case-sensitive. The example contains only example.test synthetic routes. Add only nonsensitive approved paths; unknown paths are grouped as Other / unclassified and excluded from top endpoint rankings, but counted in coverage. Missing paths are separate. Query strings and fragments stripped before lookup; no raw path or traffic IP retained. No individual-client tracking; grouping by ASN and city. Enable Request path (reqPath), Request method and Request host in DataStream. Avoid sending cookies, query parameters, client IP or headers. Use only authorized data on an approved environment. Historical records cannot be re-enriched without source logs. Upgrade with git pull --ff-only and bash scripts/check.sh --deploy; imports overwrite same dashboard UID.

Approved dynamic routes: an exact match takes precedence. If not found, complete decimal or UUID path segments are replaced with :id and checked against the same local allowlist. For example, add host,method,path,endpoint row example.test,GET,/api/transaction/:id,/api/transaction/:id. Unknown paths still never enter Loki. This is not arbitrary path discovery; static or other dynamic routes require approved inventory. Existing local endpoints.csv is preserved, so users upgrading an existing install must add approved templates themselves.

### Endpoint ranking and series limits (dashboard v9)
The collector now collapses ambiguous automatic shapes into `Other / unclassified` instead of persisting `:segment` patterns. A fully recognized safe pattern still appears as a normalized route; approved routes from the local inventory take precedence. All endpoint ranking panels also exclude legacy generic shapes. Unclassified traffic is still included in the total request count and classification coverage. Historical raw paths were intentionally not stored and cannot be recovered from Loki.

To see actual application routes rather than generic groups, obtain an approved local OpenAPI JSON or route inventory from the application team. Run the local importer (example, adjust host and prefix to the actual spec):
```bash
python3 scripts/import-endpoints.py /secure/path/openapi.json --host api.logammulia.com
python3 scripts/import-endpoints.py /secure/path/openapi.json --host api.logammulia.com --apply
podman compose restart vector
```
Do not add real routes to the Git repository. Only add `--prefix /api` when the spec paths omit that prefix. Unapproved arbitrary path segments, query strings, and IDs remain excluded.

Request rankings use standard exact `topk(3,...)`, explicit extracted-label allowlists via `keep`, and instant queries. Experimental `approx_topk` was removed because the pinned Loki query-sharding path returned HTTP 400 (see https://github.com/grafana/loki/issues/23150). Ranking and P95 queries remain subject to a finite 1000-series guard; extremely wide queries can still exceed limits. Keep the existing memory limits and start with a 5-minute window. Reimport the existing dashboard UID after upgrading. The deployment restarts Loki and Vector to load the new config; named volumes are preserved. Older classification rows may still say Normalized pattern even when excluded from ranking.

### Dashboard import fallback (no external panel plugin)
If the Grafana import UI rejects the Sankey version, use `grafana/akamai-traffic-portable.json` instead. It contains the same 23 panels, identical LogQL queries and datasource input, but uses a native table in place of the NetSage Sankey visualization. Both files share UID `dg-akamai-traffic`: select overwrite only if you intend to replace the existing dashboard (export a backup first). Download the actual JSON file, not the GitHub HTML page. Select your existing Loki datasource in the import UI. No collector or Loki restart is needed for this dashboard-only change. If import still fails, record the exact Grafana error; the integration test validates LogQL, not the Grafana UI.
