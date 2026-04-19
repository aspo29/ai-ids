# Sentinels of the Network — AI-Driven IDS

An AI-powered Intrusion Detection System (IDS) that monitors
network traffic and user behavior using Machine Learning to
detect anomalies, C2 beaconing, privilege misuse, and lateral
movement in real time. Built with a banking network context in
mind — SWIFT, ATM, and core banking infrastructure.

---

## What It Does

- Loads packet-level and NetFlow traffic data
- Monitors Windows Event Logs for suspicious user behavior
- Runs Isolation Forest (unsupervised ML) to score every event
- Tags flagged events with behavior types (CREDENTIAL_ABUSE,
  PRIVILEGE_MISUSE, INSIDER_THREAT)
- Maps all alerts to MITRE ATT&CK tactics and techniques
- Detects lateral movement when multiple agents fire together
- Sends formatted SOC alerts to terminal with severity levels
- Saves all flagged anomalies and the full attack chain report

---

## Folder Structure

    sentinels_of_the_network/
    ├── agents/
    │   ├── __init__.py              → exposes all agents as a module
    │   ├── packet_agent.py          → deep packet inspection + scoring
    │   ├── flow_agent.py            → NetFlow anomaly detection
    │   ├── behavior_agent.py        → UEBA user behavior analysis
    │   ├── alert_agent.py           → SOC alert generation + logging
    │   └── correlation_agent.py     → MITRE ATT&CK mapping + lateral movement
    ├── data/
    │   ├── sample_traffic.csv       → network traffic input data
    │   ├── sample_behavior.csv      → Windows Event Log input data
    │   └── mitre_attack_map.json    → MITRE ATT&CK technique mappings
    ├── logs/
    │   ├── anomalies.csv            → all flagged anomalous rows
    │   ├── alerts.log               → timestamped SOC alert history
    │   └── correlation_report.txt   → full MITRE ATT&CK attack chain report
    ├── config/
    │   └── settings.py              → all config values (paths / thresholds)
    ├── main.py                      → entry point — runs full pipeline
    ├── requirements.txt             → all Python dependencies
    └── README.md                    → this file

---

## Installation

**1. Clone or download the project**
```bash
cd sentinels_of_the_network
```

**2. Create and activate virtual environment**
```bash
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # Mac / Linux
```

**3. Install dependencies**
```bash
pip install -r requirements.txt
```

---

## How To Run

```bash
python main.py
```

The pipeline runs all agents in sequence and writes all output
to the logs/ folder automatically.

---

## Agents

| Agent | File | Role |
|---|---|---|
| PacketAgent | agents/packet_agent.py | Inspects packet-level data for anomalies |
| FlowAgent | agents/flow_agent.py | Analyzes NetFlow records for C2 and suspicious flows |
| BehaviorAgent | agents/behavior_agent.py | UEBA — detects insider threats and credential abuse |
| AlertAgent | agents/alert_agent.py | Evaluates results and sends severity-based SOC alerts |
| CorrelationAgent | agents/correlation_agent.py | Maps all alerts to MITRE ATT&CK and detects lateral movement |

---

## MITRE ATT&CK Coverage

| Behavior | Tactic | Technique ID | Technique |
|---|---|---|---|
| CREDENTIAL_ABUSE | Credential Access | T1110 | Brute Force |
| PRIVILEGE_MISUSE | Privilege Escalation | T1078 | Valid Accounts |
| INSIDER_THREAT | Collection | T1530 | Data from Internal Repos |
| ANOMALOUS_BEHAVIOR | Discovery | T1083 | File and Directory Discovery |
| LATERAL_MOVEMENT | Lateral Movement | T1021 | Remote Services |
| PacketAgent alerts | Initial Access | T1190 | Exploit Public Facing App |
| FlowAgent alerts | Command and Control | T1071 | Application Layer Protocol |

---

## Attack Chain Flow

```
PacketAgent         FlowAgent          BehaviorAgent
    │                    │                    │
    ▼                    ▼                    ▼
Initial Access  →  Command & Control  →  Privilege Escalation
    │
    ▼
Lateral Movement (T1021)
    │
    ▼
Collection
(data exfiltration)
```
Lateral movement is confirmed when all three agents fire
alerts in the same pipeline run — indicating a coordinated
multi-stage attack across the network.

---

## Output Files

| File | Description |
|---|---|
| logs/anomalies.csv | All rows flagged as anomalous across all agents |
| logs/alerts.log | Timestamped SOC alert history with severity levels |
| logs/correlation_report.txt | Full MITRE ATT&CK attack chain with lateral movement detection |

---

## Technology Stack

| Tool | Purpose |
|---|---|
| Python 3.11+ | Core language |
| pandas | Data loading and feature engineering |
| scikit-learn | Isolation Forest anomaly detection |
| json | MITRE ATT&CK map loading |
| datetime | Alert and report timestamping |

---

## Configuration

All paths and thresholds are set in `config/settings.py`:

```python
FLOW_DATA_PATH          = 'data/sample_traffic.csv'
BEHAVIOR_DATA_PATH      = 'data/sample_behavior.csv'
CONTAMINATION           = 0.05      # % of data expected to be anomalous
ALERT_THRESHOLD         = 10        # anomaly count for HIGH severity
CORRELATION_REPORT_PATH = 'logs/correlation_report.txt'
```

---

## Roadmap — Next Steps

- Add Kafka integration for real-time streaming data ingestion
- Add Apache Flink for stream processing and sub-second alerting
- Connect Elastic SIEM for dashboard visualization
- Add JA3/JA3S fingerprinting for encrypted TLS traffic analysis
- Add ResponseAgent — auto-isolate endpoints via ACL rules
- Expand MITRE ATT&CK coverage to all 14 tactics
- Add NRB / SWIFT network segment context for banking compliance