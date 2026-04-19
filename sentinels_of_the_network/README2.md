# Sentinels of the Network — AI-Driven IDS

An AI-powered Intrusion Detection System built for
banking network environments. Uses Machine Learning,
JA3/JA3S TLS fingerprinting, and MITRE ATT&CK mapping
to detect threats across all 14 attack tactics in
real time — with SWIFT network compliance monitoring
for NRB-regulated banking infrastructure in Nepal.

---

## What It Does

- Monitors packet-level and NetFlow traffic for anomalies
- Analyzes Windows Event Logs for insider threats
- Fingerprints TLS handshakes to detect encrypted malware C2
- Monitors SWIFT messaging subnet for NRB policy violations
- Maps all alerts to MITRE ATT&CK tactics and techniques
- Detects lateral movement across all network segments
- Auto-isolates compromised endpoints via ACL rules
- Ships all events to Elasticsearch for live SOC dashboard
- Streams real-time events via Apache Kafka and Flink

---

## Architecture
Live Traffic / CSV Data
│
▼
┌───────────────────────────────────────────┐
│              AGENT LAYER                  │
│  PacketAgent   FlowAgent   BehaviorAgent  │
│  TLSAgent      SWIFTAgent                 │
└───────────────────────────────────────────┘
│
▼
┌───────────────────────────────────────────┐
│         CORRELATION LAYER                 │
│  CorrelationAgent → MITRE ATT&CK Mapping  │
│  Lateral Movement Detection               │
└───────────────────────────────────────────┘
│
▼
┌───────────────────────────────────────────┐
│           RESPONSE LAYER                  │
│  AlertAgent → SOC alerts                  │
│  ResponseAgent → ACL endpoint isolation   │
└───────────────────────────────────────────┘
│
▼
┌───────────────────────────────────────────┐
│         VISIBILITY LAYER                  │
│  Elasticsearch → Kibana SIEM              │
│  Standalone SOC Dashboard (Flask)         │
└───────────────────────────────────────────┘

---

## Folder Structure
sentinels_of_the_network/
├── agents/
│   ├── init.py
│   ├── packet_agent.py        → Deep Packet Inspection + anomaly scoring
│   ├── flow_agent.py          → NetFlow C2 and beaconing detection
│   ├── behavior_agent.py      → UEBA insider threat and credential abuse
│   ├── tls_agent.py           → JA3/JA3S TLS fingerprint blacklisting
│   ├── swift_agent.py         → SWIFT subnet NRB compliance monitoring
│   ├── correlation_agent.py   → MITRE ATT&CK mapping + lateral movement
│   ├── alert_agent.py         → SOC alert generation and logging
│   └── response_agent.py      → Auto endpoint isolation via ACL rules
├── streaming/
│   ├── kafka_producer.py      → Simulates live event stream to Kafka
│   ├── kafka_consumer.py      → Reads Kafka topics into windows
│   ├── flink_processor.py     → Windowed stream processing + agent scoring
│   └── stream_pipeline.py     → Orchestrates Kafka → Flink → agents
├── elastic/
│   ├── elastic_client.py      → Elasticsearch connection and index setup
│   ├── index_mappings.py      → Field mappings for all sentinels-* indices
│   ├── shipper.py             → Ships agent output to Elasticsearch
│   ├── dashboard_setup.py     → Creates Kibana dashboard via API
│   └── soc_dashboard.py       → Standalone Flask SOC dashboard
├── data/
│   ├── sample_traffic.csv         → Network packet/flow input data
│   ├── sample_behavior.csv        → Windows Event Log input data
│   ├── sample_tls_traffic.csv     → TLS flow data with JA3 hashes
│   ├── sample_swift_traffic.csv   → SWIFT message flow data
│   ├── ja3_blacklist.json         → Known malicious JA3/JA3S fingerprints
│   ├── mitre_attack_map.json      → Full MITRE ATT&CK technique mappings
│   ├── mitre_full_tactics.json    → All 14 MITRE ATT&CK tactics reference
│   └── swift_network_segments.json→ NRB banking network zone definitions
├── logs/
│   ├── anomalies.csv              → All flagged anomalous rows
│   ├── alerts.log                 → Timestamped SOC alert history
│   ├── correlation_report.txt     → Full MITRE ATT&CK attack chain report
│   ├── response_actions.log       → Isolation actions with ACL rules
│   ├── blocked_ips.txt            → Persistent blocklist of isolated entities
│   └── stream_events.log          → Flink streaming window summaries
├── config/
│   └── settings.py            → All paths, thresholds, Kafka, ES settings
├── docker-compose.yml         → Kafka + Zookeeper + Elasticsearch + Kibana
├── main.py                    → Batch pipeline entry point
├── run_streaming.py           → Real-time streaming entry point
└── requirements.txt

---

## Agents

| Agent | File | Detects |
|---|---|---|
| PacketAgent | agents/packet_agent.py | Packet anomalies, malformed headers |
| FlowAgent | agents/flow_agent.py | C2 beaconing, abnormal NetFlow |
| BehaviorAgent | agents/behavior_agent.py | Insider threats, credential abuse, privilege misuse |
| TLSAgent | agents/tls_agent.py | Blacklisted JA3/JA3S, encrypted malware C2 |
| SWIFTAgent | agents/swift_agent.py | SWIFT fraud, NRB zone violations, off-hours transactions |
| CorrelationAgent | agents/correlation_agent.py | MITRE ATT&CK mapping, lateral movement |
| AlertAgent | agents/alert_agent.py | SOC alert generation with severity levels |
| ResponseAgent | agents/response_agent.py | Auto endpoint isolation via ACL rules |

---

## MITRE ATT&CK Coverage — All 14 Tactics

| Tactic ID | Tactic | Techniques Covered |
|---|---|---|
| TA0043 | Reconnaissance | T1595 Active Scanning |
| TA0042 | Resource Development | T1583 Acquire Infrastructure |
| TA0001 | Initial Access | T1190 Exploit Public App, T1078 Valid Accounts |
| TA0002 | Execution | T1059 Scripting Interpreter |
| TA0003 | Persistence | T1053 Scheduled Task |
| TA0004 | Privilege Escalation | T1078 Valid Accounts, T1548 Elevation |
| TA0005 | Defense Evasion | T1027 Obfuscated Files, T1036 Masquerading |
| TA0006 | Credential Access | T1110 Brute Force |
| TA0007 | Discovery | T1083 File Discovery, T1046 Network Scan |
| TA0008 | Lateral Movement | T1021 Remote Services |
| TA0009 | Collection | T1530 Cloud Storage, T1213 Info Repos |
| TA0010 | Exfiltration | T1048 Alt Protocol, T1041 C2 Channel |
| TA0011 | Command and Control | T1071 App Protocol, T1573 Encrypted Channel |
| TA0040 | Impact | T1486 Data Encrypted, T1498 DoS |

---

## JA3/JA3S TLS Fingerprinting

Detects malware C2 traffic without decrypting TLS:

| JA3 Hash (partial) | Malware | Severity |
|---|---|---|
| e7d705a3... | Cobalt Strike Beacon | CRITICAL |
| 72a589da... | Metasploit Meterpreter | CRITICAL |
| c12f54a3... | TrickBot Banking Trojan | CRITICAL |
| ada81814... | Emotet | CRITICAL |
| 6bea6547... | Tor Browser | HIGH |

---

## NRB / SWIFT Banking Compliance

SWIFTAgent enforces Nepal Rastra Bank network segmentation:

| NRB Rule | Policy | Violation Type |
|---|---|---|
| Rule 001 | No USER_ZONE → SWIFT_ZONE | NRB_ZONE_VIOLATION |
| Rule 002 | No INTERNET_DMZ → CORE_BANKING | CORE_BANKING_BREACH |
| Rule 004 | No ATM_ZONE → INTERNET_DMZ | NRB_ZONE_VIOLATION |
| Rule 005 | Off-hours SWIFT needs dual auth | OFF_HOURS_SWIFT |
| Rule 006 | Core banking access flagged after 22:00 | ANOMALOUS_SWIFT |
| — | High-value unauthorized transfers | HIGH_VALUE_ALERT |
| — | Abnormal SWIFT message volume | MASS_MESSAGE_BURST |

---

## Installation

```bash
git clone <repo>
cd sentinels_of_the_network
python -m venv venv
source venv/bin/activate        # Mac/Linux
venv\Scripts\activate           # Windows
pip install -r requirements.txt
```

---

## How To Run

### Batch Pipeline (recommended first)
```bash
python main.py
```

### Real-Time Streaming (requires Docker)
```bash
# Terminal 1 — start infrastructure
docker compose up -d

# Terminal 2 — start Kafka producer
python run_streaming.py producer

# Terminal 3 — start detection pipeline
python run_streaming.py consumer
```

### SOC Dashboard
```bash
# Standalone (no Kibana needed)
python -m elastic.soc_dashboard
# Open: http://localhost:8888

# Kibana (requires Docker)
docker compose up -d
python -m elastic.dashboard_setup
# Open: http://localhost:5601
```

---

## Output Files

| File | Description |
|---|---|
| logs/anomalies.csv | All flagged rows from all agents |
| logs/alerts.log | Timestamped SOC alerts with severity |
| logs/correlation_report.txt | Full MITRE ATT&CK attack chain |
| logs/response_actions.log | ACL isolation rules generated |
| logs/blocked_ips.txt | Persistent entity blocklist |
| logs/stream_events.log | Kafka/Flink streaming summaries |

---

## Technology Stack

| Tool | Purpose |
|---|---|
| Python 3.11+ | Core language |
| pandas | Data loading and feature engineering |
| scikit-learn | Isolation Forest anomaly detection |
| Apache Kafka | Real-time event streaming |
| Apache Flink (PyFlink) | Windowed stream processing |
| Elasticsearch 8.11 | Event storage and search |
| Kibana 8.11 | SIEM visualization |
| Flask | Standalone SOC dashboard |
| Docker | Kafka + Elasticsearch infrastructure |
| MITRE ATT&CK | Threat intelligence framework |
| JA3/JA3S | TLS fingerprinting standard |
| NRB Directives | Nepal banking compliance |

---

## Configuration

All settings in `config/settings.py`:

```python
CONTAMINATION           = 0.05      # anomaly % for Isolation Forest
ALERT_THRESHOLD         = 10        # SOC alert HIGH threshold
AUTO_ISOLATE_THRESHOLD  = 'HIGH'    # auto-isolate on HIGH or CRITICAL
KAFKA_BROKER            = 'localhost:9092'
ES_HOST                 = 'http://localhost:9200'
STREAM_WINDOW_SECONDS   = 5         # Flink window duration
STREAM_BATCH_SIZE       = 20        # events per Flink window
```

