<!-- # Sentinels of the Network — AI-Driven IDS

An AI-powered Intrusion Detection System (IDS) that monitors
network traffic using Machine Learning to detect anomalies,
suspicious flows, and potential cyber threats in real time.
Built for banking network environments with SWIFT, ATM, and
core banking system contexts in mind.

## What It Does

- Loads network traffic data (packet-level and flow-level)
- Cleans and extracts numeric features automatically
- Runs Isolation Forest (unsupervised ML) to score every row
- Flags anomalous rows (score = -1) as suspicious events
- Sends formatted SOC alerts to terminal with severity levels
- Saves all flagged anomalies and alerts to the logs/ folder

## Folder Structure
```
sentinels_of_the_network/
├── agents/
│   ├── init.py         → exposes all agents as a module
│   ├── packet_agent.py     → deep packet inspection + scoring
│   ├── flow_agent.py       → netflow anomaly detection
│   └── alert_agent.py      → SOC alert generation + logging
├── data/
│   └── sample_traffic.csv  → your input network traffic data
├── logs/
│   ├── anomalies.csv       → all flagged anomalous rows
│   └── alerts.log          → timestamped SOC alert history
├── config/
│   └── settings.py         → all config values (paths/threshold)
├── main.py                 → entry point — runs full pipeline
├── requirements.txt        → all Python dependencies
└── README.md               → this file
```

## Installation

1. Clone or download the project folder
2. Open terminal and navigate into the folder
```bash
cd sentinels_of_the_network
```
3. Create and activate a virtual environment
```bash
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # Mac / Linux
```
4. Install dependencies
```bash
pip install -r requirements.txt
```

## How To Run

1. Place your CSV file inside the `data/` folder
2. Update the file path in `config/settings.py` if needed
3. Run the pipeline
```bash
python main.py
```

## Agents

| Agent | File | Role |
|---|---|---|
| PacketAgent | agents/packet_agent.py | Inspects packet-level data for anomalies |
| FlowAgent | agents/flow_agent.py | Analyzes NetFlow records for suspicious flows |
| AlertAgent | agents/alert_agent.py | Evaluates results and sends SOC alerts |


## Technology Stack

| Tool | Purpose |
|---|---|
| Python 3.11+ | Core programming language |
| pandas | Data loading and cleaning |
| scikit-learn | Isolation Forest anomaly detection |
| Isolation Forest | Unsupervised ML for zero-day detection |

## Output Files

| File | Description |
|---|---|
| logs/anomalies.csv | All rows flagged as anomalous by any agent |
| logs/alerts.log | Timestamped SOC alert history with severity |

## Next Steps

- Add BehaviorAgent (UEBA) for user behavior analysis
- Add CorrelationAgent to map alerts to MITRE ATT&CK stages
- Integrate Apache Kafka for real-time streaming data
- Connect Elastic SIEM for dashboard visualization

Your final folder structure:
```
sentinels_of_the_network/
├── agents/
│   ├── __init__.py       ← updated
│   ├── packet_agent.py   ← NEW
│   ├── flow_agent.py     ← refactored
│   └── alert_agent.py    ← refactored
├── data/
│   └── sample_traffic.csv
├── logs/
│   ├── anomalies.csv     ← auto created
│   └── alerts.log        ← auto created
├── config/
│   └── settings.py       ← NEW
├── main.py               ← final version
├── README.md             ← NEW
└── requirements.txt
```
Run it:

```bash
python main.py
``` -->