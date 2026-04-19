# ─────────────────────────────────────────────
# Sentinels of the Network — SOC Dashboard
# Standalone Flask app — reads from Elasticsearch
# Run: python -m elastic.soc_dashboard
# Open: http://localhost:8888
# ─────────────────────────────────────────────

from flask import Flask, jsonify
import requests
from config.settings import ES_HOST

app = Flask(__name__)

ES = ES_HOST


def es_query(index: str, body: dict) -> dict:
    try:
        r = requests.post(
            f"{ES}/{index}/_search",
            json=body,
            headers={"Content-Type": "application/json"},
            timeout=5
        )
        return r.json()
    except Exception as e:
        return {"error": str(e)}


# ── API routes — each feeds one dashboard panel ──

@app.route("/api/severity")
def severity():
    data = es_query("sentinels-alerts", {
        "size": 0,
        "aggs": {
            "by_severity": {
                "terms": {"field": "severity", "size": 10}
            }
        }
    })
    buckets = data.get("aggregations", {}).get("by_severity", {}).get("buckets", [])
    return jsonify([{"label": b["key"], "count": b["doc_count"]} for b in buckets])


@app.route("/api/alerts_over_time")
def alerts_over_time():
    data = es_query("sentinels-alerts", {
        "size": 0,
        "aggs": {
            "over_time": {
                "date_histogram": {
                    "field"             : "@timestamp",
                    "calendar_interval" : "minute",
                    "min_doc_count"     : 1,
                },
                "aggs": {
                    "by_severity": {
                        "terms": {"field": "severity", "size": 5}
                    }
                }
            }
        }
    })
    buckets = data.get("aggregations", {}).get("over_time", {}).get("buckets", [])
    result  = []
    for b in buckets:
        for s in b.get("by_severity", {}).get("buckets", []):
            result.append({
                "time"    : b["key_as_string"],
                "severity": s["key"],
                "count"   : s["doc_count"],
            })
    return jsonify(result)


@app.route("/api/mitre_techniques")
def mitre_techniques():
    data = es_query("sentinels-correlation", {
        "size": 0,
        "aggs": {
            "techniques": {
                "terms": {"field": "technique_id", "size": 15}
            }
        }
    })
    buckets = data.get("aggregations", {}).get("techniques", {}).get("buckets", [])
    return jsonify([{"label": b["key"], "count": b["doc_count"]} for b in buckets])


@app.route("/api/top_entities")
def top_entities():
    data = es_query("sentinels-correlation", {
        "size": 0,
        "aggs": {
            "entities": {
                "terms": {"field": "entity", "size": 10}
            }
        }
    })
    buckets = data.get("aggregations", {}).get("entities", {}).get("buckets", [])
    return jsonify([{"label": b["key"], "count": b["doc_count"]} for b in buckets])


@app.route("/api/behavior_types")
def behavior_types():
    data = es_query("sentinels-behavior", {
        "size": 0,
        "aggs": {
            "btypes": {
                "terms": {"field": "behavior_type", "size": 10}
            }
        }
    })
    buckets = data.get("aggregations", {}).get("btypes", {}).get("buckets", [])
    return jsonify([{"label": b["key"], "count": b["doc_count"]} for b in buckets])


@app.route("/api/agents")
def agents():
    data = es_query("sentinels-alerts", {
        "size": 0,
        "aggs": {
            "by_agent": {
                "terms": {"field": "source_agent", "size": 10}
            }
        }
    })
    buckets = data.get("aggregations", {}).get("by_agent", {}).get("buckets", [])
    return jsonify([{"label": b["key"], "count": b["doc_count"]} for b in buckets])


@app.route("/api/isolation_tactics")
def isolation_tactics():
    data = es_query("sentinels-response", {
        "size": 0,
        "aggs": {
            "by_tactic": {
                "terms": {"field": "tactic", "size": 10}
            }
        }
    })
    buckets = data.get("aggregations", {}).get("by_tactic", {}).get("buckets", [])
    return jsonify([{"label": b["key"], "count": b["doc_count"]} for b in buckets])


@app.route("/api/stream_windows")
def stream_windows():
    data = es_query("sentinels-stream", {
        "size": 0,
        "aggs": {
            "over_time": {
                "date_histogram": {
                    "field"             : "@timestamp",
                    "calendar_interval" : "minute",
                    "min_doc_count"     : 1,
                },
                "aggs": {
                    "total": {"sum": {"field": "total_flagged"}}
                }
            }
        }
    })
    buckets = data.get("aggregations", {}).get("over_time", {}).get("buckets", [])
    return jsonify([{
        "time" : b["key_as_string"],
        "total": b.get("total", {}).get("value", 0),
    } for b in buckets])


@app.route("/api/stats")
def stats():
    def count(index):
        r = es_query(index, {"size": 0, "query": {"match_all": {}}})
        return r.get("hits", {}).get("total", {}).get("value", 0)

    return jsonify({
        "total_alerts"     : count("sentinels-alerts"),
        "total_anomalies"  : count("sentinels-anomalies"),
        "total_behaviors"  : count("sentinels-behavior"),
        "total_isolated"   : count("sentinels-response"),
        "total_correlation": count("sentinels-correlation"),
    })


@app.route("/api/recent_alerts")
def recent_alerts():
    data = es_query("sentinels-alerts", {
        "size": 8,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "_source": ["@timestamp", "severity", "source_agent", "anomaly_count"],
    })
    hits = data.get("hits", {}).get("hits", [])
    return jsonify([h["_source"] for h in hits])


@app.route("/api/recent_isolations")
def recent_isolations():
    data = es_query("sentinels-response", {
        "size": 8,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "_source": ["@timestamp", "entity", "ip_address", "severity", "tactic"],
    })
    hits = data.get("hits", {}).get("hits", [])
    return jsonify([h["_source"] for h in hits])


# ── Main HTML dashboard page ──────────────────

@app.route("/")
def dashboard():
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Sentinels of the Network — SOC Dashboard</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<style>
  :root {
    --bg        : #0a0e1a;
    --surface   : #111827;
    --border    : #1f2937;
    --accent    : #3b82f6;
    --red       : #ef4444;
    --orange    : #f97316;
    --yellow    : #eab308;
    --green     : #22c55e;
    --text      : #f1f5f9;
    --muted     : #94a3b8;
    --critical  : #dc2626;
    --high      : #ea580c;
    --medium    : #ca8a04;
    --low       : #16a34a;
  }
  * { margin:0; padding:0; box-sizing:border-box; }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: 'Segoe UI', system-ui, sans-serif;
    min-height: 100vh;
  }

  /* ── Header ── */
  .header {
    background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 100%);
    border-bottom: 1px solid #312e81;
    padding: 16px 24px;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  .header-left h1 {
    font-size: 20px;
    font-weight: 700;
    color: #c7d2fe;
    letter-spacing: 0.5px;
  }
  .header-left p {
    font-size: 12px;
    color: var(--muted);
    margin-top: 2px;
  }
  .header-right {
    display: flex;
    align-items: center;
    gap: 16px;
  }
  .live-badge {
    display: flex;
    align-items: center;
    gap: 6px;
    background: #052e16;
    border: 1px solid #166534;
    padding: 4px 12px;
    border-radius: 20px;
    font-size: 12px;
    color: var(--green);
    font-weight: 600;
  }
  .live-dot {
    width: 8px; height: 8px;
    background: var(--green);
    border-radius: 50%;
    animation: pulse 1.5s infinite;
  }
  @keyframes pulse {
    0%,100% { opacity:1; transform:scale(1); }
    50% { opacity:0.5; transform:scale(1.3); }
  }
  #last-updated {
    font-size: 11px;
    color: var(--muted);
  }

  /* ── Layout ── */
  .dashboard {
    padding: 20px 24px;
    display: flex;
    flex-direction: column;
    gap: 20px;
  }

  /* ── Stat cards row ── */
  .stat-row {
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 16px;
  }
  .stat-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 18px 20px;
    position: relative;
    overflow: hidden;
  }
  .stat-card::before {
    content: '';
    position: absolute;
    top: 0; left: 0; right: 0;
    height: 3px;
  }
  .stat-card.blue::before   { background: var(--accent); }
  .stat-card.red::before    { background: var(--red); }
  .stat-card.orange::before { background: var(--orange); }
  .stat-card.yellow::before { background: var(--yellow); }
  .stat-card.green::before  { background: var(--green); }
  .stat-label {
    font-size: 11px;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.8px;
    margin-bottom: 8px;
  }
  .stat-value {
    font-size: 32px;
    font-weight: 700;
    line-height: 1;
  }
  .stat-card.blue   .stat-value { color: #93c5fd; }
  .stat-card.red    .stat-value { color: #fca5a5; }
  .stat-card.orange .stat-value { color: #fdba74; }
  .stat-card.yellow .stat-value { color: #fde047; }
  .stat-card.green  .stat-value { color: #86efac; }
  .stat-icon {
    position: absolute;
    right: 16px; top: 50%;
    transform: translateY(-50%);
    font-size: 28px;
    opacity: 0.15;
  }

  /* ── Chart grid ── */
  .chart-grid-2 {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 20px;
  }
  .chart-grid-3 {
    display: grid;
    grid-template-columns: 1fr 1fr 1fr;
    gap: 20px;
  }
  .chart-full { width: 100%; }

  .panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px;
  }
  .panel-title {
    font-size: 13px;
    font-weight: 600;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.8px;
    margin-bottom: 16px;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .panel-title span { font-size: 16px; }
  .chart-wrap {
    position: relative;
    height: 220px;
  }
  .chart-wrap-tall {
    position: relative;
    height: 260px;
  }

  /* ── Table panels ── */
  .table-panel { overflow-x: auto; }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }
  thead th {
    text-align: left;
    padding: 8px 12px;
    color: var(--muted);
    font-weight: 600;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.6px;
    border-bottom: 1px solid var(--border);
  }
  tbody td {
    padding: 10px 12px;
    border-bottom: 1px solid #1a2233;
    color: var(--text);
  }
  tbody tr:hover { background: #161e2e; }
  tbody tr:last-child td { border-bottom: none; }

  .badge {
    display: inline-block;
    padding: 2px 10px;
    border-radius: 12px;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }
  .badge-CRITICAL { background:#3b0764; color:#e879f9; border:1px solid #7e22ce; }
  .badge-HIGH     { background:#431407; color:#fb923c; border:1px solid #c2410c; }
  .badge-MEDIUM   { background:#422006; color:#fbbf24; border:1px solid #b45309; }
  .badge-LOW      { background:#052e16; color:#4ade80; border:1px solid #15803d; }

  /* ── Severity indicator ── */
  .severity-bar {
    display: flex;
    gap: 12px;
    margin-bottom: 16px;
    flex-wrap: wrap;
  }
  .sev-item {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
  }
  .sev-dot {
    width: 10px; height: 10px;
    border-radius: 50%;
  }

  /* ── Mitre heatmap ── */
  .mitre-grid {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .mitre-row {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .mitre-label {
    font-size: 12px;
    color: var(--muted);
    width: 60px;
    text-align: right;
    flex-shrink: 0;
  }
  .mitre-bar-wrap {
    flex: 1;
    background: #1a2233;
    border-radius: 4px;
    height: 22px;
    overflow: hidden;
  }
  .mitre-bar-fill {
    height: 100%;
    background: linear-gradient(90deg, #1d4ed8, #7c3aed);
    border-radius: 4px;
    display: flex;
    align-items: center;
    padding-left: 8px;
    font-size: 11px;
    font-weight: 600;
    color: white;
    transition: width 0.6s ease;
    min-width: 30px;
  }
</style>
</head>
<body>

<div class="header">
  <div class="header-left">
    <h1>🛡 Sentinels of the Network — SOC Dashboard</h1>
    <p>AI-Driven Intrusion Detection System · MITRE ATT&CK · Real-time Threat Intelligence</p>
  </div>
  <div class="header-right">
    <div class="live-badge">
      <div class="live-dot"></div>
      LIVE
    </div>
    <div id="last-updated">Last updated: —</div>
  </div>
</div>

<div class="dashboard">

  <!-- ── Stat Cards ── -->
  <div class="stat-row">
    <div class="stat-card blue">
      <div class="stat-label">Total Alerts</div>
      <div class="stat-value" id="stat-alerts">—</div>
      <div class="stat-icon">🚨</div>
    </div>
    <div class="stat-card red">
      <div class="stat-label">Anomalies Detected</div>
      <div class="stat-value" id="stat-anomalies">—</div>
      <div class="stat-icon">⚠️</div>
    </div>
    <div class="stat-card orange">
      <div class="stat-label">Behavior Flags</div>
      <div class="stat-value" id="stat-behaviors">—</div>
      <div class="stat-icon">👤</div>
    </div>
    <div class="stat-card yellow">
      <div class="stat-label">Correlated Events</div>
      <div class="stat-value" id="stat-correlation">—</div>
      <div class="stat-icon">🔗</div>
    </div>
    <div class="stat-card green">
      <div class="stat-label">Endpoints Isolated</div>
      <div class="stat-value" id="stat-isolated">—</div>
      <div class="stat-icon">🔒</div>
    </div>
  </div>

  <!-- ── Row 2: Alert Timeline (full width) ── -->
  <div class="panel chart-full">
    <div class="panel-title"><span>📈</span> SOC Alerts Over Time — by Severity</div>
    <div class="chart-wrap-tall">
      <canvas id="chart-timeline"></canvas>
    </div>
  </div>

  <!-- ── Row 3: Severity + Behavior donuts + Agents bar ── -->
  <div class="chart-grid-3">
    <div class="panel">
      <div class="panel-title"><span>🔴</span> Alert Severity Breakdown</div>
      <div class="chart-wrap">
        <canvas id="chart-severity"></canvas>
      </div>
    </div>
    <div class="panel">
      <div class="panel-title"><span>👤</span> Behavior Type Breakdown</div>
      <div class="chart-wrap">
        <canvas id="chart-behavior"></canvas>
      </div>
    </div>
    <div class="panel">
      <div class="panel-title"><span>🤖</span> Alerts by Agent</div>
      <div class="chart-wrap">
        <canvas id="chart-agents"></canvas>
      </div>
    </div>
  </div>

  <!-- ── Row 4: MITRE heatmap + Stream timeline ── -->
  <div class="chart-grid-2">
    <div class="panel">
      <div class="panel-title"><span>🗂</span> MITRE ATT&CK Techniques Detected</div>
      <div id="mitre-grid" class="mitre-grid" style="min-height:220px"></div>
    </div>
    <div class="panel">
      <div class="panel-title"><span>📡</span> Streaming — Flagged Events Per Window</div>
      <div class="chart-wrap">
        <canvas id="chart-stream"></canvas>
      </div>
    </div>
  </div>

  <!-- ── Row 5: Top entities + Isolation tactics ── -->
  <div class="chart-grid-2">
    <div class="panel">
      <div class="panel-title"><span>🎯</span> Top Flagged Entities</div>
      <div class="chart-wrap">
        <canvas id="chart-entities"></canvas>
      </div>
    </div>
    <div class="panel">
      <div class="panel-title"><span>🚫</span> Isolation Actions by Tactic</div>
      <div class="chart-wrap">
        <canvas id="chart-isolation"></canvas>
      </div>
    </div>
  </div>

  <!-- ── Row 6: Recent alerts + recent isolations tables ── -->
  <div class="chart-grid-2">
    <div class="panel table-panel">
      <div class="panel-title"><span>📋</span> Recent SOC Alerts</div>
      <table>
        <thead>
          <tr>
            <th>Time</th>
            <th>Severity</th>
            <th>Agent</th>
            <th>Anomalies</th>
          </tr>
        </thead>
        <tbody id="table-alerts">
          <tr><td colspan="4" style="color:var(--muted);text-align:center">Loading...</td></tr>
        </tbody>
      </table>
    </div>
    <div class="panel table-panel">
      <div class="panel-title"><span>🔒</span> Recent Isolation Actions</div>
      <table>
        <thead>
          <tr>
            <th>Time</th>
            <th>Entity</th>
            <th>IP</th>
            <th>Tactic</th>
          </tr>
        </thead>
        <tbody id="table-isolations">
          <tr><td colspan="4" style="color:var(--muted);text-align:center">Loading...</td></tr>
        </tbody>
      </table>
    </div>
  </div>

</div><!-- end dashboard -->

<script>
// ── Color palettes ──────────────────────────────
const SEV_COLORS = {
  CRITICAL: '#e879f9',
  HIGH    : '#fb923c',
  MEDIUM  : '#fbbf24',
  LOW     : '#4ade80',
};
const PALETTE = [
  '#3b82f6','#8b5cf6','#ec4899','#f97316',
  '#eab308','#22c55e','#14b8a6','#f43f5e',
  '#a855f7','#06b6d4',
];

// ── Chart instances ─────────────────────────────
const charts = {};

function makeChart(id, type, data, options = {}) {
  const ctx = document.getElementById(id);
  if (!ctx) return;
  if (charts[id]) charts[id].destroy();
  charts[id] = new Chart(ctx, {
    type,
    data,
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          labels: { color: '#94a3b8', font: { size: 11 } }
        }
      },
      scales: type === 'bar' || type === 'line' ? {
        x: { ticks: { color: '#64748b', font:{size:10} }, grid: { color: '#1f2937' } },
        y: { ticks: { color: '#64748b', font:{size:10} }, grid: { color: '#1f2937' } },
      } : undefined,
      ...options,
    }
  });
}

// ── Fetch and render each panel ─────────────────

async function loadStats() {
  const d = await fetch('/api/stats').then(r => r.json());
  document.getElementById('stat-alerts').textContent     = d.total_alerts?.toLocaleString()      || '0';
  document.getElementById('stat-anomalies').textContent  = d.total_anomalies?.toLocaleString()   || '0';
  document.getElementById('stat-behaviors').textContent  = d.total_behaviors?.toLocaleString()   || '0';
  document.getElementById('stat-correlation').textContent= d.total_correlation?.toLocaleString() || '0';
  document.getElementById('stat-isolated').textContent   = d.total_isolated?.toLocaleString()    || '0';
}

async function loadSeverityChart() {
  const d = await fetch('/api/severity').then(r => r.json());
  makeChart('chart-severity', 'doughnut', {
    labels  : d.map(x => x.label),
    datasets: [{
      data           : d.map(x => x.count),
      backgroundColor: d.map(x => SEV_COLORS[x.label] || '#64748b'),
      borderColor    : '#111827',
      borderWidth    : 3,
    }]
  }, { plugins: { legend: { position: 'bottom', labels: { color: '#94a3b8', font:{size:11} } } } });
}

async function loadTimeline() {
  const d   = await fetch('/api/alerts_over_time').then(r => r.json());
  const sevs = [...new Set(d.map(x => x.severity))];
  const times= [...new Set(d.map(x => x.time))];

  const datasets = sevs.map((sev, i) => ({
    label          : sev,
    data           : times.map(t => {
      const found = d.find(x => x.time === t && x.severity === sev);
      return found ? found.count : 0;
    }),
    backgroundColor: SEV_COLORS[sev] || PALETTE[i],
    borderColor    : SEV_COLORS[sev] || PALETTE[i],
    fill           : false,
    tension        : 0.4,
    pointRadius    : 3,
  }));

  makeChart('chart-timeline', 'line', { labels: times, datasets }, {
    plugins: { legend: { position: 'top', labels: { color: '#94a3b8', font:{size:11} } } },
    scales: {
      x: { ticks: { color: '#64748b', font:{size:9}, maxRotation: 45 }, grid: { color: '#1f2937' } },
      y: { ticks: { color: '#64748b', font:{size:10} }, grid: { color: '#1f2937' } },
    }
  });
}

async function loadMitreChart() {
  const d   = await fetch('/api/mitre_techniques').then(r => r.json());
  const max = Math.max(...d.map(x => x.count), 1);
  const grid= document.getElementById('mitre-grid');
  grid.innerHTML = d.length === 0
    ? '<p style="color:var(--muted);text-align:center;padding:40px 0">No data yet — run main.py</p>'
    : d.map(x => `
      <div class="mitre-row">
        <div class="mitre-label">${x.label}</div>
        <div class="mitre-bar-wrap">
          <div class="mitre-bar-fill" style="width:${Math.max(8, (x.count/max)*100)}%">
            ${x.count}
          </div>
        </div>
      </div>`).join('');
}

async function loadTopEntities() {
  const d = await fetch('/api/top_entities').then(r => r.json());
  makeChart('chart-entities', 'bar', {
    labels  : d.map(x => x.label),
    datasets: [{
      label          : 'Events',
      data           : d.map(x => x.count),
      backgroundColor: PALETTE,
      borderRadius   : 4,
    }]
  }, {
    indexAxis: 'y',
    plugins  : { legend: { display: false } },
  });
}

async function loadBehaviorChart() {
  const d = await fetch('/api/behavior_types').then(r => r.json());
  makeChart('chart-behavior', 'pie', {
    labels  : d.map(x => x.label.split(' | ')[0]),
    datasets: [{
      data           : d.map(x => x.count),
      backgroundColor: PALETTE,
      borderColor    : '#111827',
      borderWidth    : 2,
    }]
  }, { plugins: { legend: { position: 'bottom', labels: { color: '#94a3b8', font:{size:10} } } } });
}

async function loadAgentsChart() {
  const d = await fetch('/api/agents').then(r => r.json());
  makeChart('chart-agents', 'bar', {
    labels  : d.map(x => x.label),
    datasets: [{
      label          : 'Alerts',
      data           : d.map(x => x.count),
      backgroundColor: ['#3b82f6','#8b5cf6','#ec4899','#f97316','#22c55e'],
      borderRadius   : 4,
    }]
  }, { plugins: { legend: { display: false } } });
}

async function loadIsolationChart() {
  const d = await fetch('/api/isolation_tactics').then(r => r.json());
  makeChart('chart-isolation', 'bar', {
    labels  : d.map(x => x.label),
    datasets: [{
      label          : 'Isolations',
      data           : d.map(x => x.count),
      backgroundColor: '#ef4444',
      borderRadius   : 4,
    }]
  }, {
    indexAxis: 'y',
    plugins  : { legend: { display: false } },
  });
}

async function loadStreamChart() {
  const d = await fetch('/api/stream_windows').then(r => r.json());
  makeChart('chart-stream', 'line', {
    labels  : d.map(x => x.time),
    datasets: [{
      label          : 'Flagged Events',
      data           : d.map(x => x.total),
      backgroundColor: 'rgba(59,130,246,0.2)',
      borderColor    : '#3b82f6',
      fill           : true,
      tension        : 0.4,
      pointRadius    : 3,
    }]
  }, {
    plugins: { legend: { display: false } },
    scales : {
      x: { ticks: { color: '#64748b', font:{size:9}, maxRotation:45 }, grid: { color: '#1f2937' } },
      y: { ticks: { color: '#64748b', font:{size:10} }, grid: { color: '#1f2937' } },
    }
  });
}

async function loadRecentAlerts() {
  const d   = await fetch('/api/recent_alerts').then(r => r.json());
  const tbody = document.getElementById('table-alerts');
  if (!d.length) {
    tbody.innerHTML = '<tr><td colspan="4" style="color:var(--muted);text-align:center">No alerts yet</td></tr>';
    return;
  }
  tbody.innerHTML = d.map(a => `
    <tr>
      <td style="color:var(--muted);font-size:11px">${a['@timestamp']?.slice(11,19) || '—'}</td>
      <td><span class="badge badge-${a.severity}">${a.severity || '—'}</span></td>
      <td>${a.source_agent || '—'}</td>
      <td>${a.anomaly_count ?? '—'}</td>
    </tr>`).join('');
}

async function loadRecentIsolations() {
  const d   = await fetch('/api/recent_isolations').then(r => r.json());
  const tbody = document.getElementById('table-isolations');
  if (!d.length) {
    tbody.innerHTML = '<tr><td colspan="4" style="color:var(--muted);text-align:center">No isolations yet</td></tr>';
    return;
  }
  tbody.innerHTML = d.map(a => `
    <tr>
      <td style="color:var(--muted);font-size:11px">${a['@timestamp']?.slice(11,19) || '—'}</td>
      <td style="color:#fb923c;font-weight:600">${a.entity || '—'}</td>
      <td style="font-size:11px;color:var(--muted)">${a.ip_address || '—'}</td>
      <td style="font-size:11px">${a.tactic || '—'}</td>
    </tr>`).join('');
}

// ── Refresh all panels ──────────────────────────
async function refreshAll() {
  await Promise.all([
    loadStats(),
    loadSeverityChart(),
    loadTimeline(),
    loadMitreChart(),
    loadTopEntities(),
    loadBehaviorChart(),
    loadAgentsChart(),
    loadIsolationChart(),
    loadStreamChart(),
    loadRecentAlerts(),
    loadRecentIsolations(),
  ]);
  document.getElementById('last-updated').textContent =
    'Last updated: ' + new Date().toLocaleTimeString();
}

// ── Initial load + auto-refresh every 30s ───────
refreshAll();
setInterval(refreshAll, 30000);
</script>
</body>
</html>"""


if __name__ == "__main__":
    print("═" * 55)
    print("  SENTINELS — SOC DASHBOARD STARTING")
    print("  Open: http://localhost:8888")
    print("═" * 55)
    app.run(host="0.0.0.0", port=8888, debug=False)