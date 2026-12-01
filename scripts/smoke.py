#!/usr/bin/env python3
"""Synthetic-only authenticated NDJSON + gzip + Loki query test."""
import base64
import gzip
import json
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

root = Path(__file__).resolve().parents[1]
env = dict(line.strip().split("=", 1) for line in (root / ".env").read_text().splitlines()
           if line.strip() and not line.lstrip().startswith("#") and "=" in line)
auth = "Basic " + base64.b64encode((env["INGEST_USER"] + ":" + env["INGEST_PASSWORD"]).encode()).decode()
receiver = "http://127.0.0.1:18686/akamai/waf"
loki = "http://127.0.0.1:13100"
run = "synthetic-" + uuid.uuid4().hex
started = time.time_ns() - 5_000_000_000

def post(data, *, authenticated=True, compressed=False, url=receiver):
    headers = {"Content-Type": "application/json"}
    if authenticated:
        headers["Authorization"] = auth
    if compressed:
        headers["Content-Encoding"] = "gzip"
        data = gzip.compress(data)
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code

def expect(name, actual, expected):
    if isinstance(expected, int):
        expected = (expected,)
    if actual not in expected:
        raise RuntimeError(f"{name}: HTTP {actual}; expected {expected}")
    print(f"PASS: {name} (HTTP {actual})", flush=True)

def query(selector):
    params = urllib.parse.urlencode({"query": selector, "start": started, "end": time.time_ns(), "limit": 1000})
    with urllib.request.urlopen(loki + "/loki/api/v1/query_range?" + params, timeout=10) as r:
        data = json.load(r)
    return [json.loads(v[1]) for stream in data["data"]["result"] for v in stream["values"]]

def event(suffix, action, status):
    return {
        "type": "akamai_siem",
        "attackData": {"clientIP": "192.0.2.10", "appliedAction": action, "rules": "OTUwMDAy%3bOTUwMDA2", "ruleData": "never-store-raw"},
        "geo": {"asn": "64500", "country": "ID"},
        "httpMessage": {"start": str(int(time.time()) - 30), "host": "example.test", "method": "GET", "status": str(status), "requestId": run + suffix, "query": "never-store-raw", "requestHeaders": "never-store-raw"},
    }

def ndjson(*records):
    return ("\n".join(json.dumps(x) for x in records) + "\n").encode()

# Wait for receiver startup without creating log events.
for attempt in range(60):
    try:
        if post(ndjson({"access_validation": True}), authenticated=False) in (401, 403):
            break
    except (OSError, urllib.error.URLError):
        pass
    time.sleep(1)
else:
    raise RuntimeError("Vector authentication/receiver not ready")

expect("authenticated validation", post(ndjson({"access_validation": True})), 200)
expect("plain NDJSON and metadata", post(ndjson(event("-denied", "deny", 403), {"offset": "test", "limit": 10, "total": 1})), 200)
expect("gzip NDJSON", post(ndjson(event("-alert", "alert", 403)), compressed=True), 200)
expect("malformed JSON sanitized", post(b"{not-json}\n"), 200)
expect("missing credentials rejected", post(ndjson(event("-unauth", "deny", 403)), authenticated=False), (401, 403))
expect("wrong path rejected", post(ndjson(event("-wrongpath", "deny", 403)), url=receiver + "/other"), (404, 405))

for attempt in range(60):
    try:
        records = [r for r in query('{source="akamai",dataset="waf"} |= "' + run + '"')]
        diagnostics = query('{source="akamai",dataset="diagnostic"}')
        controls = query('{source="akamai",dataset="control"}')
        if len(records) >= 2 and len(controls) >= 2 and any(r.get("reason") == "invalid_json" for r in diagnostics):
            break
    except (OSError, urllib.error.URLError):
        pass
    time.sleep(1)
else:
    raise RuntimeError("Expected WAF and diagnostic events not found in Loki")
assert len(records) == 2, records
assert {r["action"] for r in records} == {"deny", "alert"}, records
assert all(r["status_code"] == 403 for r in records), records
assert all(r["rule_ids"] == ["950002", "950006"] for r in records), records
assert all(r["event_time_valid"] and 25 <= r["ingestion_lag_seconds"] <= 120 for r in records), records
assert all("never-store-raw" not in json.dumps(r) for r in records), records
assert sum(r.get("reason") == "validation_or_batch_metadata" for r in controls) >= 2, controls
assert all(r.get("dataset") == "waf" for r in records)
print("PASS: control records are isolated from WAF statistics", flush=True)
print("PASS: auth, exact path, validation, NDJSON, gzip, normalization, rule decoding, diagnostics and Loki query")

# Delivery Products fixture uses official flat JSON field names.
def delivery(suffix, country, status, size, cache):
    return {"version": 4, "streamId": "12345", "cp": "123456", "reqId": run + suffix,
            "reqTimeSec": str(time.time() - 30), "bytes": str(size), "cliIP": "192.0.2.10",
            "statusCode": str(status), "proto": "HTTPS", "reqHost": "example.test",
            "reqMethod": "GET", "country": country, "asn": "64500",
            "state": "Jawa%20Barat" if country == "ID" else "Virginia",
            "city": "Bandung" if country == "ID" else "Herndon", "serverCountry": "SG",
            "breadcrumbs": "//BC/%5Ba=192.0.2.1,c=o,k=0,l=1%5D" if cache == "0" else "-",
            "cacheStatus": cache, "cacheable": "1", "turnAroundTimeMSec": "12",
            "transferTimeMSec": "30", "reqPath": "api/products?private=never-store-raw" if country == "ID" else "never-store-raw", "cookie": "never-store-raw"}
batch = [delivery("-cdn-id", "ID", 200, 1000, "1"), delivery("-cdn-us", "US", 503, 2000, "0")]
expect("delivery plain", post(ndjson(batch[0])), 200)
expect("delivery gzip", post(ndjson(batch[1]), compressed=True), 200)
for attempt in range(60):
    traffic = query('{source="akamai",dataset="traffic"} |= "' + run + '"')
    if len(traffic) >= 2: break
    time.sleep(1)
else:
    raise RuntimeError("Delivery records not found; recent normalized traffic=" + repr(query('{source="akamai",dataset="traffic"}')) + "; diagnostics=" + repr(query('{source="akamai",dataset="diagnostic"}')))
assert len(traffic) == 2, traffic
assert {r["country"] for r in traffic} == {"ID", "US"}, traffic
assert {r["status_class"] for r in traffic} == {"2xx", "5xx"}, traffic
assert sum(r["response_bytes"] for r in traffic) == 3000, traffic
assert {r["city"] for r in traffic} == {"BANDUNG", "HERNDON"}, traffic
assert {r["origin_route"] for r in traffic} == {"Origin observed", "Edge cache present"}, traffic
assert all(r["asn"] == "64500" and r["asn_name"] == "Documentation network (synthetic)" for r in traffic), traffic
assert {r["endpoint"] for r in traffic} == {"/api/products", "Other / unclassified"}, traffic
assert {r["endpoint_kind"] for r in traffic} == {"Approved route", "Unclassified route"}, traffic
assert all(r["event_time_valid"] and "never-store-raw" not in json.dumps(r) and "source_ip" not in r for r in traffic), traffic
print("PASS: delivery parsing, geo, status, bytes and sensitive field exclusion", flush=True)

# Validate the integrated dashboard layout and plugin dependency.
command_center = json.loads((root / "grafana/akamai-traffic.json").read_text())
panels = command_center["panels"]
assert command_center["uid"] == "dg-akamai-traffic"
assert len(panels) == 23 and len({p["id"] for p in panels}) == len(panels)
assert {"netsage-sankey-panel", "table", "logs", "stat", "timeseries"} <= {p["type"] for p in panels}
assert any(r["id"] == "netsage-sankey-panel" for r in command_center["__requires"])
for i, p in enumerate(panels):
    a = p["gridPos"]
    assert 0 <= a["x"] < 24 and a["x"] + a["w"] <= 24 and a["y"] >= 0 and a["h"] > 0 and a["w"] > 0
    for q in panels[i+1:]:
        b = q["gridPos"]
        assert a["x"]+a["w"] <= b["x"] or b["x"]+b["w"] <= a["x"] or a["y"]+a["h"] <= b["y"] or b["y"]+b["h"] <= a["y"], (p["title"], q["title"])
assert all('src_country="ID"' in t["expr"] for p in panels for t in p["targets"])
print("PASS: single dashboard layout, unique panels, map and Sankey dependency", flush=True)

# Report the Loki response body and panel when a query fails, not just HTTP status.
def metric_result(expr, panel_title):
    params = urllib.parse.urlencode({"query": expr, "time": time.time_ns()})
    try:
        with urllib.request.urlopen(loki + "/loki/api/v1/query?" + params, timeout=20) as r:
            data = json.load(r)
    except urllib.error.HTTPError as exc:
        detail = exc.read(4096).decode("utf-8", errors="replace")
        raise RuntimeError(f"LogQL panel {panel_title}: HTTP {exc.code}: {detail}") from exc
    if data.get("status") != "success":
        raise RuntimeError(f"LogQL panel {panel_title}: {data.get('error', 'unknown error')}")
    return data["data"]["result"]

# Scope metric assertions to this synthetic run; the US fixture must not count.
def test_panel_result(panel_id):
    expr = next(p for p in panels if p["id"] == panel_id)["targets"][0]["expr"]
    expr = expr.replace('$__range', '15m').replace('{source="akamai",dataset="traffic"}', '{source="akamai",dataset="traffic"} |= "' + run + '"')
    return metric_result(expr, f"synthetic panel {panel_id}")
assert sum(float(x["value"][1]) for x in test_panel_result(1)) == 1
assert sum(float(x["value"][1]) for x in test_panel_result(4)) == 1000
flow_rows = test_panel_result(21)
assert len(flow_rows) == 1 and flow_rows[0]["metric"]["network"] == "AS64500 · Documentation network (synthetic)", flow_rows
assert flow_rows[0]["metric"]["operation"] == "GET /api/products" and flow_rows[0]["metric"]["origin_route"] == "Edge cache present", flow_rows
assert sum(float(x["value"][1]) for x in test_panel_result(20)) == 0
endpoint_rows = test_panel_result(22)
assert len(endpoint_rows) == 1 and endpoint_rows[0]["metric"]["endpoint"] == "/api/products" and float(endpoint_rows[0]["value"][1]) == 1, endpoint_rows
client_rows = test_panel_result(23)
assert len(client_rows) == 1 and client_rows[0]["metric"]["network"] == "AS64500 · Documentation network (synthetic)" and client_rows[0]["metric"]["endpoint"] == "/api/products", client_rows
print("PASS: ASN enrichment and approved endpoint rankings", flush=True)
print("PASS: Indonesia-only totals, ASN-to-endpoint flow and origin exclusion", flush=True)

# Execute every dashboard metric expression against Loki, not just JSON syntax.
for dashboard_path in sorted((root / "grafana").glob("*.json")):
    dashboard = json.loads(dashboard_path.read_text())
    for panel in dashboard["panels"]:
        for target in panel.get("targets", []):
            if panel["type"] == "logs":
                continue
            expr = target["expr"].replace("$__range", "15m")
            metric_result(expr, panel["title"])
            print("PASS: LogQL " + panel["title"], flush=True)

