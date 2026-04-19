# Sentinels of the Network — AI-Driven IDS

An AI-powered Intrusion Detection System (IDS) monitoring network traffic, user behavior, encrypted traffic, and operational systems to detect anomalies, Command and Control (C2) beaconing, privilege misuse, and lateral movement in real time. Built natively keeping highly secure environments, like banking networks (SWIFT, ATM, core banking), in mind, ensuring Nepal Rastra Bank (NRB) compliance.

This project natively integrates Machine Learning (Isolation Forests), UEBA (User & Entity Behavior Analytics), TLS fingerprinting (JA3/JA3S), and comprehensive MITRE ATT&CK framework mapping.

---
## Architecture Flow

```text
        Live Traffic / CSV Data
                  │
                  ▼
┌───────────────────────────────────────────┐
│              AGENT LAYER                  │
│  PacketAgent   FlowAgent   BehaviorAgent  │
│  TLSAgent      SWIFTAgent  ZeekAgent      │
│  SuricataAgent SyslogAgent ATMAgent       │
│  CoreBankingAgent                         │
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
```

---
## The Agents (13 Total Agents)

The system currently consists of **13 specialized agents**. There are no duplicates; each is focused on a specific layer of the internal network architecture or performs a supporting operational role.

### Detection Agents (10)
| Agent | Role & Detection Scope |
|---|---|
| **PacketAgent** | Deep Packet Inspection (DPI) for malformed headers, protocol anomalies. |
| **FlowAgent** | Analyzes NetFlow/IPFIX data for macro-level statistical deviations and C2 beaconing. |
| **BehaviorAgent** | UEBA analysis on Windows Event Logs detecting insider threats and compromised credentials. |
| **TLSAgent** | JA3/JA3S TLS fingerprinting to detect encrypted malware bounds without decryption. |
| **SWIFTAgent** | Validates SWIFT messaging logs to ensure network segment compliance (NRB rules) and off-hours validations. |
| **ZeekAgent** | General stream interpretation of standard Zeek network endpoints. |
| **SuricataAgent** | Handles translation and verification of Suricata signature triggers. |
| **SyslogAgent** | Broad infrastructural analytics on OS logs (Linux/Unix). |
| **ATMAgent** | Detects fraudulent routing and usage request metrics on ATM Switch segments. |
| **CoreBankingAgent**| Evaluates queries tracing directly to CBS (Core Banking Systems) internal breaches. |

### Operational Agents (3)
| Agent | Role & Operational Scope |
|---|---|
| **AlertAgent** | Ingests anomalous inputs and parses standard SOC severities. |
| **CorrelationAgent**| MITRE ATT&CK Multi-signal fusion. It correlates agents (i.e. *Packet* + *Flow* + *Behavior*) to identify full chains like Lateral Movement. |
| **ResponseAgent** | Auto-Isolates/containment using programmatic API execution for firewall ACL drops. |

---
## MITRE ATT&CK Coverage 
The `CorrelationAgent` spans behavior mapping across **all 14 tactics**:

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

### Visualized Attack Chain Example
```text
PacketAgent         FlowAgent          BehaviorAgent
    │                    │                    │
    ▼                    ▼                    ▼
Initial Access  →  Command & Control  →  Privilege Escalation
    │
    ▼
Lateral Movement (T1021)
    │
    ▼
Collection (data exfiltration)
```

---
## Unique Feature Capabilities

### JA3/JA3S TLS Fingerprinting
The `TLSAgent` utilizes known JA3 cryptography tracking to classify encrypted C2 nodes without breaking TLS.
* `e7d705a3...` -> Cobalt Strike Beacon (CRITICAL)
* `72a589da...` -> Metasploit Meterpreter (CRITICAL)
* `c12f54a3...` -> TrickBot Banking Trojan (CRITICAL)
* `6bea6547...` -> Tor Browser Nodes (HIGH)

### Banking Compliance Engine
The `SWIFTAgent` actively verifies the rules of Banking Directives against segmentation boundaries:
* **Rule 001**: Triggers `NRB_ZONE_VIOLATION` if a `USER_ZONE` connects natively to `SWIFT_ZONE`.
* **Rule 002**: Triggers `CORE_BANKING_BREACH` if `INTERNET_DMZ` queries `CORE_BANKING`.
* **Rule 005**: Reports `OFF_HOURS_SWIFT` requests that bypass strict time policies.

---
## Getting Started & Using the Project

It has been designed to be incredibly easy to invoke to allow plug-and-play local development and testing.

### System Requirements
* **Python 3.10+** installed.
* **Elasticsearch & Kibana** if using the visual dashboard (or Docker to run them seamlessly).
* The **Raw Dataset** (Due to Github file size limits, the primary 717 MB `cicids2017_cleaned.csv` is not in this repository. Please download it below).

### Getting the Dataset
You will need traffic datasets to fully test the pipeline capabilities. 
* Download the Primary Dataset from Kaggle:
  [CICIDS2017 Cleaned Dataset](https://www.kaggle.com/datasets/ericanacletoribeiro/cicids2017-cleaned-and-preprocessed?resource=download)
* Place the file at `sentinels_of_the_network/data/cicids2017_cleaned.csv`.
* (Sample files for other agents are already included in the `data/` folder).

### Setting up Configuration
Key thresholds and configurations run off variables inside `config/settings.py`:
* `CONTAMINATION`: The Isolation forest anomaly bounds percentage.
* `ALERT_THRESHOLD`: Baseline alert thresholds for Severity triggers.
* `AUTO_ISOLATE_THRESHOLD`: Set to `HIGH` or `CRITICAL` for response automation.
* `STREAM_WINDOW_SECONDS`: Data streaming timing gaps via Apache Flink.

### Easy Setup Command Execution

Run these commands in your terminal to get up and running:

```bash
# 1. Clone the environment
git clone https://github.com/aspo29/ai-ids.git
cd ai-ids/sentinels_of_the_network

# 2. Setup your Virtual Environment
python -m venv venv
source venv/bin/activate       # Mac / Linux
# venv\Scripts\activate        # Windows

# 3. Install required libraries
pip install -r requirements.txt
```

---
## Running the Application

### 1. The Real-Time IDS Pipeline
The primary pipeline integrates all 13 agents and saves correlations inside the `/logs` directory automatically. Simply run:
```bash
cd sentinels_of_the_network
python main.py
```

### Output Files Produced
Pipeline results are compiled internally into the `logs/` directory.
* `anomalies.csv`: Raw log output of every individually flagged row across operations.
* `alerts.log`: Timestamp SOC severity reports.
* `correlation_report.txt`: MITRE ATT&CK structured incident breakdowns.
* `response_actions.log`: Tracklist of execution configurations processed by the Response Agent.
* `stream_events.log`: Streaming outputs from Apache Kafka processes.

### 2. Live Data Streams & Desktop Dashboards (Optional)
Analytics are shipped to Elasticsearch by default. A `docker-compose.yml` file is provided to spin up your visualization backend stack (ES, Kibana, Kafka, Zookeeper).
```bash
cd sentinels_of_the_network
docker-compose up -d
```
* **Real-time Kafka Stream Production**:
  Start your event stream (Terminal 2): `python run_streaming.py producer`
  Read streams via Pipeline (Terminal 3): `python run_streaming.py consumer`
* **Kibana SIEM Dashboard**: Available at `http://localhost:5601`.
* **Standalone Flask SOC UI**: You can also use the lightweight built-in dashboard instead:
  ```bash
  python -m elastic.soc_dashboard
  # Dashboard will be live at: http://localhost:8888
  ```
![dashboard](dashboard.gif)
---
## Looking Ahead: Future Improvements

This codebase is actively in the **Development Stage**. To bring this fully to production, contributions or enhancements are highlighted below:
1. **Model Training & Drifting**: Integrate scripts that actively retrain the Isolation Forests utilizing continuous feedback loop evaluations from SOC.
2. **Active Network Quarantine Actions**: Upgrading CLI isolated ACL drops to function directly against API limits over specific hardware suites (PaloAlto, Cisco).
3. **Containerizing the Core Applications**: Fully packaging agents inside a Kubernetes cluster Deployment via a standard Dockerfile configuration.
