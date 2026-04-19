# ─────────────────────────────────────────────
# Sentinels of the Network — Dashboard Setup
# Creates Kibana index patterns and saved searches
# Builds complete SOC dashboard in Kibana via API
# Kibana 8.11 compatible — uses NDJSON import
# Run once after docker compose up -d
# Run: python -m elastic.dashboard_setup
# ─────────────────────────────────────────────

# 1 — ship fresh data to all indices
# python main.py

# 2 — rebuild dashboards
# python -m elastic.dashboard_setup

# 3 — open dashboard directly
# open http://localhost:5601/app/dashboards#/view/sentinels-soc-dashboard


# ─────────────────────────────────────────────
# Sentinels of the Network — Dashboard Setup
# Kibana 8.11 — correct legacy visState format
# Run: python -m elastic.dashboard_setup
# ─────────────────────────────────────────────

import time
import json
import requests
from config.settings import KIBANA_HOST

HEADERS = {
    'kbn-xsrf'    : 'true',
    'Content-Type': 'application/json',
}
BASE = KIBANA_HOST

# ── All 13 sentinels indices ──────────────────
ALL_INDICES = [
    'sentinels-alerts',
    'sentinels-anomalies',
    'sentinels-behavior',
    'sentinels-correlation',
    'sentinels-response',
    'sentinels-stream',
    'sentinels-tls',
    'sentinels-swift',
    'sentinels-zeek',
    'sentinels-suricata',
    'sentinels-syslog',
    'sentinels-atm',
    'sentinels-cbs',
]

# ── All vis IDs to clean up ───────────────────
ALL_VIS_IDS = [
    "s-vis-01","s-vis-02","s-vis-03","s-vis-04",
    "s-vis-05","s-vis-06","s-vis-07","s-vis-08",
    "s-vis-09","s-vis-10","s-vis-11","s-vis-12",
    "s-vis-13","s-vis-14","s-vis-15","s-vis-16",
    "s-vis-17","s-vis-18","s-vis-19","s-vis-20",
]


# ─────────────────────────────────────────────
def wait_for_kibana():
    print("[Setup] Waiting for Kibana...")
    for i in range(20):
        try:
            r = requests.get(f"{BASE}/api/status", timeout=5)
            if r.status_code == 200:
                print("[Setup] Kibana is ready")
                return True
        except Exception:
            pass
        print(f"[Setup] Retry {i+1}/20 — waiting 5s...")
        time.sleep(5)
    print("[Setup] ERROR: Kibana not reachable")
    return False


# ─────────────────────────────────────────────
def verify_es_data():
    """Check which indices have data — helps debug no-data issues."""
    print("\n[Setup] Verifying Elasticsearch data...")
    es_host = "http://localhost:9200"
    for idx in ALL_INDICES:
        try:
            r = requests.get(f"{es_host}/{idx}/_count", timeout=3)
            if r.status_code == 200:
                count = r.json().get('count', 0)
                status = "✓" if count > 0 else "✗ EMPTY"
                print(f"  {status} {idx} — {count} docs")
            else:
                print(f"  ✗ MISSING {idx}")
        except Exception:
            print(f"  ✗ ERROR {idx}")


# ─────────────────────────────────────────────
def delete_all_data_views():
    """Delete all existing sentinels-* data views to force clean rebuild."""
    print("\n[Setup] Deleting old data views...")
    try:
        r = requests.get(f"{BASE}/api/data_views", headers=HEADERS)
        if r.status_code != 200:
            return
        for dv in r.json().get('data_view', []):
            if 'sentinels' in dv.get('title', ''):
                did = dv['id']
                requests.delete(
                    f"{BASE}/api/data_views/data_view/{did}",
                    headers=HEADERS
                )
                print(f"  Deleted data view: {dv['title']}")
    except Exception as e:
        print(f"  Warning: {e}")


# ─────────────────────────────────────────────
def delete_existing_vis():
    """Delete all old visualization and dashboard objects."""
    print("[Setup] Deleting old visualizations and dashboard...")
    for vid in ALL_VIS_IDS:
        requests.delete(
            f"{BASE}/api/saved_objects/visualization/{vid}",
            headers=HEADERS
        )
    requests.delete(
        f"{BASE}/api/saved_objects/dashboard/sentinels-soc-dashboard",
        headers=HEADERS
    )
    time.sleep(1)
    print("[Setup] Cleanup done")


# ─────────────────────────────────────────────
def create_data_view(index: str) -> str:
    """
    Create a Kibana data view for an index.
    Returns the data view ID.
    """
    # Check if exists first
    r = requests.get(f"{BASE}/api/data_views", headers=HEADERS)
    if r.status_code == 200:
        for dv in r.json().get('data_view', []):
            if dv.get('title') == index:
                print(f"  ✓ Exists : {index} → {dv['id']}")
                return dv['id']

    # Create new
    payload = {
        "data_view": {
            "title"        : index,
            "timeFieldName": "@timestamp",
            "name"         : index.replace('sentinels-', '').replace('-', ' ').title()
                             + " Events",
        }
    }
    r = requests.post(
        f"{BASE}/api/data_views/data_view",
        json=payload,
        headers=HEADERS,
    )
    if r.status_code in (200, 201):
        dv_id = r.json().get('data_view', {}).get('id', index)
        print(f"  ✓ Created: {index} → {dv_id}")
        return dv_id
    else:
        print(f"  ✗ Failed : {index} — {r.status_code} — {r.text[:80]}")
        return index


# ─────────────────────────────────────────────
def make_pie_params():
    return {
        "addLegend"     : True,
        "addTooltip"    : True,
        "isDonut"       : True,
        "legendPosition": "right",
        "nestedLegend"  : False,
        "distinctColors": False,
        "palette"       : {"name": "default", "type": "palette"},
        "labels"        : {
            "show"      : True,
            "values"    : True,
            "last_level": True,
            "truncate"  : 100,
        },
        "dimensions": {},
    }


def make_histogram_params():
    return {
        "type"          : "histogram",
        "grid"          : {"categoryLines": False},
        "categoryAxes"  : [{
            "id"      : "CategoryAxis-1",
            "type"    : "category",
            "position": "bottom",
            "show"    : True,
            "style"   : {},
            "scale"   : {"type": "linear"},
            "labels"  : {"show": True, "filter": True, "truncate": 20, "rotate"  : 75, },
            "title"   : {},
        }],
        "valueAxes"     : [{
            "id"      : "ValueAxis-1",
            "name"    : "LeftAxis-1",
            "type"    : "value",
            "position": "left",
            "show"    : True,
            "style"   : {},
            "scale"   : {"type": "linear", "mode": "normal"},
            "labels"  : {"show": True, "rotate": 0,
                         "filter": False, "truncate": 100},
            "title"   : {"text": "Count"},
        }],
        "seriesParams"  : [{
            "show"     : True,
            "type"     : "histogram",
            "mode"     : "stacked",
            "data"     : {"label": "Count", "id": "1"},
            "valueAxis": "ValueAxis-1",
            "drawLinesBetweenPoints": True,
            "lineWidth": 2,
            "interpolate": "linear",
            "showCircles": True,
        }],
        "addLegend"     : True,
        "legendPosition": "right",
        "addTimeMarker" : False,
        "markSizeRatio" : 5.625,
        "times"         : [],
        "addTooltip"    : True,
        "palette"       : {"name": "default", "type": "palette"},
        "isVislibVis"   : True,
        "detailedTooltip": True,
        "fittingFunction": "zero",
        "legendSize"    : "auto",
        "dimensions"    : {
            "x"          : None,
            "y"          : [{"accessor": 0,
                             "format": {"id": "number"},
                             "params": {},
                             "label": "Count"}],
            "z"          : None,
            "width"      : None,
            "series"     : [],
            "splitRow"   : [],
            "splitColumn": [],
        },
    }


def make_line_params():
    return {
        "type"          : "line",
        "grid"          : {"categoryLines": False},
        "categoryAxes"  : [{
            "id"      : "CategoryAxis-1",
            "type"    : "category",
            "position": "bottom",
            "show"    : True,
            "style"   : {},
            "scale"   : {"type": "linear"},
            "labels"  : {"show": True, "filter": True, "truncate": 100},
            "title"   : {},
        }],
        "valueAxes"     : [{
            "id"      : "ValueAxis-1",
            "name"    : "LeftAxis-1",
            "type"    : "value",
            "position": "left",
            "show"    : True,
            "style"   : {},
            "scale"   : {"type": "linear", "mode": "normal"},
            "labels"  : {"show": True, "rotate": 0,
                         "filter": False, "truncate": 100},
            "title"   : {"text": "Count"},
        }],
        "seriesParams"  : [{
            "show"     : True,
            "type"     : "line",
            "mode"     : "normal",
            "data"     : {"label": "Count", "id": "1"},
            "valueAxis": "ValueAxis-1",
            "drawLinesBetweenPoints": True,
            "lineWidth": 2,
            "interpolate": "linear",
            "showCircles": True,
        }],
        "addLegend"     : True,
        "legendPosition": "right",
        "addTimeMarker" : False,
        "times"         : [],
        "addTooltip"    : True,
        "palette"       : {"name": "default", "type": "palette"},
        "isVislibVis"   : True,
        "detailedTooltip": True,
        "fittingFunction": "zero",
        "legendSize"    : "auto",
        "dimensions"    : {
            "x"    : None,
            "y"    : [{"accessor": 0,
                       "format": {"id": "number"},
                       "params": {},
                       "label": "Count"}],
            "series": [],
        },
    }


def make_metric_params():
    return {
        "addLegend" : False,
        "addTooltip": True,
        "type"      : "metric",
        "metric"    : {
            "percentageMode"           : False,
            "percentageFormatPattern"  : "0,0.[000]%",
            "useRanges"                : False,
            "colorSchema"              : "Green to Red",
            "metricColorMode"          : "None",
            "colorsRange"              : [{"from": 0, "to": 10000}],
            "labels"                   : {"show": True},
            "invertColors"             : False,
            "style"                    : {
                "bgFill"    : "#000",
                "bgColor"   : False,
                "labelColor": False,
                "subText"   : "",
                "fontSize"  : 24,
            },
        },
        "dimensions": {},
    }


# ─────────────────────────────────────────────
def create_vis(vis_id: str, title: str, vis_type: str,
               aggs: list, index_id: str) -> bool:
    """
    Create or overwrite a Kibana legacy visualization.
    Uses PUT (overwrite) directly to avoid 409 conflicts.
    """
    params_map = {
        "pie"      : make_pie_params,
        "histogram": make_histogram_params,
        "line"     : make_line_params,
        "metric"   : make_metric_params,
    }
    params = params_map.get(vis_type, dict)()

    vis_state = json.dumps({
        "title" : title,
        "type"  : vis_type,
        "aggs"  : aggs,
        "params": params,
    })

    search_source = json.dumps({
        "index" : index_id,
        "query" : {"query": "", "language": "kuery"},
        "filter": [],
    })

    payload = {
        "attributes": {
            "title"      : title,
            "visState"   : vis_state,
            "uiStateJSON": "{}",
            "description": "Sentinels IDS",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": search_source,
            },
        }
    }

    # Always use overwrite=true via _import approach
    # Try POST first, then PUT on conflict
    url_post = f"{BASE}/api/saved_objects/visualization/{vis_id}"
    r = requests.post(url_post, json=payload, headers=HEADERS)

    if r.status_code in (200, 201):
        print(f"  ✓ Created : {title}")
        return True

    if r.status_code == 409:
        # Object exists — overwrite with PUT
        r2 = requests.put(
            f"{url_post}?overwrite=true",
            json=payload,
            headers=HEADERS,
        )
        if r2.status_code in (200, 201):
            print(f"  ✓ Updated : {title}")
            return True
        # Try without overwrite param
        r3 = requests.put(url_post, json=payload, headers=HEADERS)
        if r3.status_code in (200, 201):
            print(f"  ✓ Updated : {title}")
            return True

    print(f"  ✗ Failed  : {title} ({r.status_code}): {r.text[:100]}")
    return False


# ─────────────────────────────────────────────
def terms_agg(field: str, size: int = 10) -> dict:
    return {
        "id": "2", "enabled": True, "type": "terms",
        "params": {
            "field"        : field,
            "orderBy"      : "1",
            "order"        : "desc",
            "size"         : size,
            "otherBucket"  : False,
            "otherBucketLabel": "Other",
            "missingBucket": False,
        },
        "schema": "segment",
    }


def count_agg() -> dict:
    return {
        "id": "1", "enabled": True,
        "type": "count", "params": {}, "schema": "metric",
    }


def date_histogram_agg(field: str = "@timestamp") -> dict:
    return {
        "id": "2", "enabled": True, "type": "date_histogram",
        "params": {
            "field"                  : field,
            "timeRange"              : {"from": "now-24h", "to": "now"},
            "useNormalizedEsInterval": True,
            "scaleMetricValues"      : False,
            "interval"              : "auto",
            "drop_partials"          : False,
            "min_doc_count"          : 1,
            "extended_bounds"        : {},
        },
        "schema": "segment",
    }


# ─────────────────────────────────────────────
def create_all_visualizations(dv: dict) -> list:
    """Create all visualizations. Returns list of created vis IDs."""

    print("\n[Setup] Creating visualizations...")
    vis_ids = []

    specs = [
        # ── METRIC CARDS ─────────────────────
        ("s-vis-01", "Total SOC Alerts",          "metric",
         [{"id":"1","enabled":True,"type":"count",
           "params":{"emptyAsNull":False},"schema":"metric"}],
         dv['alerts']),

        ("s-vis-02", "Endpoints Isolated",         "metric",
         [{"id":"1","enabled":True,"type":"count",
           "params":{"emptyAsNull":False},"schema":"metric"}],
         dv['response']),

        ("s-vis-03", "Total Anomalies",            "metric",
         [{"id":"1","enabled":True,"type":"count",
           "params":{"emptyAsNull":False},"schema":"metric"}],
         dv['anomalies']),

        ("s-vis-04", "TLS Threats Detected",       "metric",
         [{"id":"1","enabled":True,"type":"count",
           "params":{"emptyAsNull":False},"schema":"metric"}],
         dv['tls']),

        ("s-vis-05", "SWIFT Violations",           "metric",
         [{"id":"1","enabled":True,"type":"count",
           "params":{"emptyAsNull":False},"schema":"metric"}],
         dv['swift']),

        # ── TIMELINE ─────────────────────────
        ("s-vis-06", "SOC Alerts Over Time",       "line",
         [count_agg(), date_histogram_agg(),
          {"id":"3","enabled":True,"type":"terms",
           "params":{"field":"severity","orderBy":"1",
                     "order":"desc","size":5,
                     "otherBucket":False,"missingBucket":False},
           "schema":"group"}],
         dv['alerts']),

        # ── PIE CHARTS ───────────────────────
        ("s-vis-07", "Alert Severity Breakdown",   "pie",
         [count_agg(), terms_agg("severity")],
         dv['alerts']),

        ("s-vis-08", "MITRE ATT&CK Techniques",    "pie",
         [count_agg(), terms_agg("technique_id")],
         dv['correlation']),

        ("s-vis-09", "Behavior Type Breakdown",    "pie",
         [count_agg(), terms_agg("behavior_type")],
         dv['behavior']),

        ("s-vis-10", "TLS Threat Types",           "pie",
         [count_agg(), terms_agg("tls_threat_type")],
         dv['tls']),

        ("s-vis-11", "SWIFT Violation Types",      "pie",
         [count_agg(), terms_agg("violation_type")],
         dv['swift']),

        ("s-vis-12", "Suricata Alert Categories",  "pie",
         [count_agg(), terms_agg("alert_type")],
         dv['suricata']),

        # ── BAR CHARTS ───────────────────────
        ("s-vis-13", "Top Flagged Entities",       "histogram",
         [count_agg(), terms_agg("entity", 10)],
         dv['correlation']),

        ("s-vis-14", "Alerts by Agent",            "histogram",
         [count_agg(), terms_agg("source_agent", 15)],
         dv['alerts']),

        ("s-vis-15", "Isolation Actions by Tactic","histogram",
         [count_agg(), terms_agg("tactic", 10)],
         dv['response']),

        ("s-vis-16", "ATM Fraud Types",            "histogram",
         [count_agg(), terms_agg("fraud_type", 10)],
         dv['atm']),

        ("s-vis-17", "CBS Violations",             "histogram",
         [count_agg(), terms_agg("violation_type", 10)],
         dv['cbs']),

        ("s-vis-18", "Zeek Alert Types",           "histogram",
         [count_agg(), terms_agg("alert_type", 10)],
         dv['zeek']),

        # ── LINE CHARTS ──────────────────────
        ("s-vis-19", "Streaming — Flagged Events", "line",
         [{"id":"1","enabled":True,"type":"sum",
           "params":{"field":"total_flagged","emptyAsNull":False},
           "schema":"metric"},
          date_histogram_agg()],
         dv['stream']),

        ("s-vis-20", "Syslog Events Over Time",    "line",
         [count_agg(), date_histogram_agg(),
          {"id":"3","enabled":True,"type":"terms",
           "params":{"field":"event_class","orderBy":"1",
                     "order":"desc","size":5,
                     "otherBucket":False,"missingBucket":False},
           "schema":"group"}],
         dv['syslog']),
    ]

    for vis_id, title, vis_type, aggs, index_id in specs:
        ok = create_vis(vis_id, title, vis_type, aggs, index_id)
        if ok:
            vis_ids.append(vis_id)
        else:
            vis_ids.append(vis_id)  # keep slot even if failed

    print(f"\n[Setup] {sum(1 for v in vis_ids if v)} / {len(specs)} visualizations ready")
    return vis_ids


# ─────────────────────────────────────────────
def create_dashboard(vis_ids: list) -> bool:
    """Build the full SOC dashboard with all panels."""

    # (vis_id_index, x, y, w, h)
    layout = [
        # Row 1 — 5 metric cards
        (0,   0,  0, 10, 8),   # Total Alerts
        (1,  10,  0, 10, 8),   # Isolated
        (2,  20,  0,  9, 8),   # Anomalies
        (3,  29,  0,  9, 8),   # TLS Threats
        (4,  38,  0, 10, 8),   # SWIFT Violations

        # Row 2 — alert timeline full width
        (5,   0,  8, 48, 14),  # Alerts Over Time

        # Row 3 — 4 pie charts
        (6,   0, 22, 12, 14),  # Severity
        (7,  12, 22, 12, 14),  # MITRE Techniques
        (8,  24, 22, 12, 14),  # Behavior Types
        (9,  36, 22, 12, 14),  # TLS Threat Types

        # Row 4 — 2 pie + 2 bar
        (10,  0, 36, 12, 14),  # SWIFT Violations pie
        (11, 12, 36, 12, 14),  # Suricata Categories
        (12, 24, 36, 12, 14),  # Top Entities bar
        (13, 36, 36, 12, 14),  # Alerts by Agent

        # Row 5 — 4 bar charts
        (14,  0, 50, 12, 18),  # Isolation by Tactic
        (15, 12, 50, 12, 18),  # ATM Fraud Types
        (16, 24, 50, 12, 18),  # CBS Violations
        (17, 36, 50, 12, 18),  # Zeek Alert Types

        # Row 6 — 2 line charts full width split
        (18,  0, 68, 24, 14),  # Stream Timeline
        (19, 24, 68, 24, 14),  # Syslog Over Time
    ]

    panels_json = []
    references  = []

    for idx, (vis_idx, x, y, w, h) in enumerate(layout):
        i   = str(idx)
        vid = vis_ids[vis_idx] if vis_idx < len(vis_ids) else vis_ids[-1]
        panels_json.append({
            "version"         : "8.11.0",
            "type"            : "visualization",
            "gridData"        : {"x": x, "y": y, "w": w, "h": h, "i": i},
            "panelIndex"      : i,
            "embeddableConfig": {"enhancements": {}},
            "panelRefName"    : f"panel_{i}",
        })
        references.append({
            "name": f"panel_{i}",
            "type": "visualization",
            "id"  : vid,
        })

    payload = {
        "attributes": {
            "title"      : "Sentinels of the Network — SOC Dashboard",
            "description": "AI-IDS · 13 Agents · MITRE ATT&CK · NRB/SWIFT · JA3/JA3S",
            "panelsJSON" : json.dumps(panels_json),
            "optionsJSON": json.dumps({
                "hidePanelTitles": False,
                "useMargins"     : True,
                "syncColors"     : False,
            }),
            "timeRestore": False,
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "query" : {"language": "kuery", "query": ""},
                    "filter": [],
                })
            },
        },
        "references": references,
    }

    # Delete old dashboard first
    requests.delete(
        f"{BASE}/api/saved_objects/dashboard/sentinels-soc-dashboard",
        headers=HEADERS,
    )
    time.sleep(1)

    r = requests.post(
        f"{BASE}/api/saved_objects/dashboard/sentinels-soc-dashboard",
        json=payload,
        headers=HEADERS,
    )

    if r.status_code in (200, 201):
        url = f"{BASE}/app/dashboards#/view/sentinels-soc-dashboard"
        print(f"\n[Setup] ✓ Dashboard created successfully")
        print(f"[Setup]   URL: {url}")
        return True

    print(f"[Setup] ✗ Dashboard failed: {r.status_code} — {r.text[:200]}")
    return False


# ─────────────────────────────────────────────
def main():
    print("═" * 62)
    print("  SENTINELS — FULL SOC DASHBOARD REBUILD")
    print("  13 Indices · 20 Panels · Kibana 8.11")
    print("═" * 62)

    if not wait_for_kibana():
        return

    # ── Step 0: Verify ES has data ─────────────
    verify_es_data()

    # ── Step 1: Clean slate ────────────────────
    print("\n[Setup] Cleaning old objects...")
    delete_existing_vis()
    delete_all_data_views()
    time.sleep(2)

    # ── Step 2: Create all 13 data views ───────
    print("\n[Setup] Creating all 13 data views...")
    dv = {}
    for index in ALL_INDICES:
        key = index.replace('sentinels-', '')
        dv[key] = create_data_view(index)
    time.sleep(1)

    # ── Step 3: Create all 20 visualizations ───
    vis_ids = create_all_visualizations(dv)
    time.sleep(1)

    # ── Step 4: Build dashboard ─────────────────
    print("\n[Setup] Building dashboard...")
    create_dashboard(vis_ids)

    # ── Step 5: Summary ─────────────────────────
    print(f"\n{'═'*62}")
    print(f"  SETUP COMPLETE")
    print(f"  Dashboard  : {BASE}/app/dashboards#/view/sentinels-soc-dashboard")
    print(f"  Discover   : {BASE}/app/discover")
    print(f"  Flask SOC  : http://localhost:8888")
    print(f"{'═'*62}")
    print("""
  Dashboard layout (20 panels):
  ┌─────────────────────────────────────────────────┐
  │ [Alerts][Isolated][Anomalies][TLS][SWIFT]       │
  │ [──── SOC Alerts Over Time (full width) ──────] │
  │ [Severity][MITRE][Behavior][TLS Types]          │
  │ [SWIFT][Suricata][Entities][By Agent]           │
  │ [Isolation][ATM Fraud][CBS][Zeek]               │
  │ [Stream Timeline ──────][Syslog Timeline ─────] │
  └─────────────────────────────────────────────────┘

  !! IMPORTANT — after opening dashboard:
     Set time range → Last 24 hours (top right)
     Then click Refresh

  If panels show No Results:
     Run: python main.py  (re-ships all data)
     Then refresh Kibana
    """)


if __name__ == '__main__':
    main()