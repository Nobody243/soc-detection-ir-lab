#!/usr/bin/env python3
"""
Builds the "Bahria SOC Triage (SIMULATED)" dashboard in the Wazuh dashboard
(OpenSearch Dashboards) through its saved-objects API.

Run it ON THE WAZUH SERVER (it talks to https://127.0.0.1):

    python3 build_triage_dashboard.py

The admin password is read from the WAZUH_PASS environment variable, or, if
that is not set, from ~/wazuh-install.out (written by the Wazuh installer).
It is never printed. Safe to run again: objects are overwritten by id.
"""
import base64
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request

BASE = "https://127.0.0.1"
USER = "admin"
PATTERN = "wazuh-alerts-*"
PREFIX = "bahria-soc-"          # id prefix of every object this script owns


def password() -> str:
    if os.environ.get("WAZUH_PASS"):
        return os.environ["WAZUH_PASS"]
    path = os.path.expanduser("~/wazuh-install.out")
    text = open(path, encoding="utf-8", errors="replace").read()
    m = re.search(r"User:\s*admin\s*\n.*?Password:\s*(\S+)", text)
    if not m:
        sys.exit("Could not find the admin password; set WAZUH_PASS.")
    return m.group(1)


CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE          # self-signed lab certificate
AUTH = "Basic " + base64.b64encode(f"{USER}:{password()}".encode()).decode()


def api(method: str, path: str, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method, headers={
        "Authorization": AUTH, "osd-xsrf": "true", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
            return json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path} -> HTTP {e.code}: {e.read().decode()[:400]}")


# --------------------------------------------------------------------------
# 1. index pattern: find it and refresh its field list (so data.src_ip etc.
#    from the synthetic portal logs can be used in visualisations)
# --------------------------------------------------------------------------
found = api("GET", "/api/saved_objects/_find?type=index-pattern&per_page=100")
ip = next((o for o in found["saved_objects"] if o["attributes"]["title"] == PATTERN), None)
if not ip:
    sys.exit(f"Index pattern {PATTERN} not found - open the Wazuh dashboard once in a browser first.")
IP_ID = ip["id"]

meta = "&".join(f"meta_fields={m}" for m in ("_source", "_id", "_type", "_index", "_score"))
fresh = api("GET", f"/api/index_patterns/_fields_for_wildcard?pattern={PATTERN}&{meta}")["fields"]
old = {f["name"]: f for f in json.loads(ip["attributes"].get("fields", "[]"))}
fields = []
for f in fresh:
    prev = old.get(f["name"], {})
    fields.append({
        "name": f["name"], "type": f["type"], "esTypes": f.get("esTypes"),
        "count": prev.get("count", 0), "scripted": False,
        "searchable": f["searchable"], "aggregatable": f["aggregatable"],
        "readFromDocValues": f.get("readFromDocValues", False),
    })
api("PUT", f"/api/saved_objects/index-pattern/{IP_ID}", {"attributes": {"fields": json.dumps(fields)}})
names = {f["name"] for f in fields if f["aggregatable"]}
print(f"index pattern {PATTERN}: {len(old)} -> {len(fields)} fields")

NEEDED = ["rule.level", "rule.id", "rule.description", "rule.mitre.id", "rule.mitre.technique",
          "rule.mitre.tactic", "agent.name", "data.src_ip", "data.dstuser", "timestamp"]
missing = [n for n in NEEDED if n not in names]
if missing:
    print("WARNING: not aggregatable / not present yet:", ", ".join(missing))

VERSION = api("GET", "/api/status")["version"]["number"]

# --------------------------------------------------------------------------
# 2. helpers to describe visualisations
# --------------------------------------------------------------------------
REF = [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": IP_ID}]

SEVERITY = [
    {"input": {"query": "rule.level >= 15", "language": "kuery"}, "label": "Critical (15+)"},
    {"input": {"query": "rule.level >= 12 and rule.level < 15", "language": "kuery"}, "label": "High (12-14)"},
    {"input": {"query": "rule.level >= 7 and rule.level < 12", "language": "kuery"}, "label": "Medium (7-11)"},
    {"input": {"query": "rule.level < 7", "language": "kuery"}, "label": "Low (0-6)"},
]


def source(query: str) -> str:
    return json.dumps({"query": {"query": query, "language": "kuery"}, "filter": [],
                       "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})


def vis(vid: str, title: str, vtype: str, params: dict, aggs: list, query: str = "") -> dict:
    state = {"title": title, "type": vtype, "params": params, "aggs": aggs}
    return {"type": "visualization", "id": PREFIX + vid, "references": REF, "attributes": {
        "title": title, "visState": json.dumps(state), "uiStateJSON": "{}", "description": "",
        "version": 1, "kibanaSavedObjectMeta": {"searchSourceJSON": source(query)}}}


def count(label: str = "Alerts") -> dict:
    return {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": label}}


def terms(aid: str, field: str, schema: str, size: int, label: str) -> dict:
    return {"id": aid, "enabled": True, "type": "terms", "schema": schema, "params": {
        "field": field, "orderBy": "1", "order": "desc", "size": size, "otherBucket": False,
        "otherBucketLabel": "Other", "missingBucket": False, "missingBucketLabel": "Missing",
        "customLabel": label}}


def severity_split(aid: str, schema: str) -> dict:
    return {"id": aid, "enabled": True, "type": "filters", "schema": schema, "params": {"filters": SEVERITY}}


def metric_params() -> dict:
    return {"addTooltip": True, "addLegend": False, "type": "metric", "metric": {
        "percentageMode": False, "useRanges": False, "colorSchema": "Green to Red",
        "metricColorMode": "None", "colorsRange": [{"from": 0, "to": 100000}],
        "labels": {"show": True}, "invertColors": False,
        "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "", "fontSize": 44}}}


def pie_params() -> dict:
    return {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right", "isDonut": True,
            "labels": {"show": False, "values": True, "last_level": True, "truncate": 100}}


def xy_params(kind: str, horizontal: bool, stacked: bool, axis_title: str) -> dict:
    return {
        "type": kind, "grid": {"categoryLines": False},
        "categoryAxes": [{"id": "CategoryAxis-1", "type": "category",
                          "position": "left" if horizontal else "bottom", "show": True, "style": {},
                          "scale": {"type": "linear"},
                          "labels": {"show": True, "filter": not horizontal, "truncate": 200, "rotate": 0},
                          "title": {}}],
        "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value",
                       "position": "bottom" if horizontal else "left", "show": True, "style": {},
                       "scale": {"type": "linear", "mode": "normal"},
                       "labels": {"show": True, "rotate": 0 if not horizontal else 75, "filter": True, "truncate": 100},
                       "title": {"text": axis_title}}],
        "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked" if stacked else "normal",
                          "data": {"label": axis_title, "id": "1"}, "valueAxis": "ValueAxis-1",
                          "drawLinesBetweenPoints": True, "lineWidth": 2, "showCircles": True}],
        "addTooltip": True, "addLegend": stacked, "legendPosition": "right", "times": [],
        "addTimeMarker": False, "labels": {"show": False},
        "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"}}


def table_params(per_page: int = 8) -> dict:
    return {"perPage": per_page, "showPartialRows": False, "showMetricsAtAllLevels": False,
            "sort": {"columnIndex": None, "direction": None}, "showTotal": False, "totalFunc": "sum",
            "percentageCol": ""}


date_hist = {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment", "params": {
    "field": "timestamp", "timeRange": {"from": "now-24h", "to": "now"},
    "useNormalizedOpenSearchInterval": True, "scaleMetricValues": False, "interval": "auto",
    "drop_partials": False, "min_doc_count": 1, "extended_bounds": {}}}

# --------------------------------------------------------------------------
# 3. the panels
# --------------------------------------------------------------------------
objects = [
    vis("m-total", "Total alerts", "metric", metric_params(), [count("Total alerts")]),
    vis("m-high", "High and critical alerts (level 12+)", "metric", metric_params(),
        [count("Level 12+ alerts")], "rule.level >= 12"),
    vis("m-custom", "Custom detections fired", "metric", metric_params(),
        [count("Custom detections")], "rule.id: (100103 or 100104 or 100110 or 100111 or 100112)"),
    vis("m-portal-fail", "Portal failed logins (simulated)", "metric", metric_params(),
        [count("Portal failed logins")], "rule.id: 100102"),

    vis("time-severity", "Alerts over time by severity", "histogram",
        xy_params("histogram", horizontal=False, stacked=True, axis_title="Alerts"),
        [count(), date_hist, severity_split("3", "group")]),
    vis("pie-severity", "Alerts by severity", "pie", pie_params(), [count(), severity_split("2", "segment")]),

    vis("bar-technique", "Top MITRE ATT&CK techniques", "horizontal_bar",
        xy_params("horizontal_bar", horizontal=True, stacked=False, axis_title="Alerts"),
        [count(), terms("2", "rule.mitre.technique", "segment", 10, "Technique")]),
    vis("pie-tactic", "Alerts by ATT&CK tactic", "pie", pie_params(),
        [count(), terms("2", "rule.mitre.tactic", "segment", 10, "Tactic")]),

    vis("tbl-custom", "Custom detections (ITC411 rules)", "table", table_params(),
        [count(), terms("2", "rule.id", "bucket", 10, "Rule ID"),
         terms("3", "rule.mitre.id", "bucket", 3, "ATT&CK ID"),
         terms("4", "rule.level", "bucket", 1, "Level"),
         terms("5", "agent.name", "bucket", 5, "Host")],
        "rule.id: (100103 or 100104 or 100110 or 100111 or 100112)"),
    vis("tbl-hosts", "Top affected hosts", "table", table_params(5),
        [count(), terms("2", "agent.name", "bucket", 5, "Host")], "rule.level >= 7"),
    vis("tbl-portal-ip", "Portal: top source addresses with failed logins (simulated)", "table", table_params(5),
        [count("Failed logins"), terms("2", "data.src_ip", "bucket", 8, "Source address")], "rule.id: 100102"),
    vis("tbl-portal-user", "Portal: most targeted accounts (simulated)", "table", table_params(5),
        [count("Failed logins"), terms("2", "data.dstuser", "bucket", 8, "Account")], "rule.id: 100102"),
]

search_id = PREFIX + "search-high"
objects.append({"type": "search", "id": search_id, "references": REF, "attributes": {
    "title": "Recent high-severity alerts (level 10+)", "description": "", "hits": 0,
    "columns": ["agent.name", "rule.level", "rule.id", "rule.description", "rule.mitre.id"],
    "sort": [["timestamp", "desc"]], "version": 1,
    "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
        "query": {"query": "rule.level >= 10 and not rule.groups: tuned_false_positive", "language": "kuery"},
        "filter": [], "highlightAll": True, "version": True,
        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})}}})

# layout: 48 columns wide. (object id, type, x, y, w, h)
layout = [
    ("m-total", "visualization", 0, 0, 12, 7), ("m-high", "visualization", 12, 0, 12, 7),
    ("m-custom", "visualization", 24, 0, 12, 7), ("m-portal-fail", "visualization", 36, 0, 12, 7),
    ("time-severity", "visualization", 0, 7, 32, 14), ("pie-severity", "visualization", 32, 7, 16, 14),
    ("bar-technique", "visualization", 0, 21, 28, 15), ("pie-tactic", "visualization", 28, 21, 20, 15),
    ("search-high", "search", 0, 36, 48, 18),
    ("tbl-custom", "visualization", 0, 54, 30, 14), ("tbl-hosts", "visualization", 30, 54, 18, 14),
    ("tbl-portal-ip", "visualization", 0, 68, 24, 13), ("tbl-portal-user", "visualization", 24, 68, 24, 13),
]
panels, refs = [], []
for i, (oid, otype, x, y, w, h) in enumerate(layout):
    panels.append({"version": VERSION, "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(i + 1)},
                   "panelIndex": str(i + 1), "embeddableConfig": {}, "panelRefName": f"panel_{i}"})
    refs.append({"name": f"panel_{i}", "type": otype, "id": PREFIX + oid})

DASH_ID = PREFIX + "triage"
objects.append({"type": "dashboard", "id": DASH_ID, "references": refs, "attributes": {
    "title": "Bahria SOC Triage (SIMULATED)",
    "description": "ITC411 Project 4 alert-triage dashboard. All Bahria E-8 telemetry is simulated or lab-generated.",
    "hits": 0, "panelsJSON": json.dumps(panels),
    "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
    "version": 1, "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now",
    "refreshInterval": {"pause": False, "value": 30000},
    "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
        {"query": {"query": "", "language": "kuery"}, "filter": []})}}})

result = api("POST", "/api/saved_objects/_bulk_create?overwrite=true", objects)
errors = [o for o in result.get("saved_objects", []) if o.get("error")]
for o in errors:
    print("ERROR", o["type"], o["id"], o["error"])
print(f"created/updated {len(result.get('saved_objects', [])) - len(errors)} objects, {len(errors)} errors")
print(f"dashboard: https://<wazuh-server>/app/dashboards#/view/{DASH_ID}")
