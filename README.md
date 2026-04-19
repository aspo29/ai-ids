# Sentinels of the Network — AI-Driven IDS

An AI-powered Intrusion Detection System (IDS) monitoring network traffic, user behavior, and operational systems to detect anomalies, Command and Control (C2) beaconing, privilege misuse, and lateral movement in real time. It is built natively keeping highly secure environments, like banking networks (SWIFT, ATM, core banking), in mind. 

This project integrates Machine Learning (Isolation Forests), UEBA (User & Entity Behavior Analytics), and MITRE ATT&CK framework mapping.

---
## Concepts & Architecture

### The Agents (13 Total Agents)
The system currently consists of **13 specialized agents**. There are no duplicates; each is focused on a specific layer of the internal network architecture or performs a supporting operational role.

#### Detection Agents (10)
1. **PacketAgent**: Deep Packet Inspection (DPI), hunting for malformed headers and protocol anomalies.
2. **FlowAgent**: Analyzes NetFlow/IPFIX data, uncovering macro-level statistical deviations and C2 beaconing.
3. **BehaviorAgent**: User & Entity Behavior Analytics (UEBA), processing Windows Event Logs for insider threats and compromised credentials.
4. **TLSAgent**: Uses JA3/JA3S fingerprinting techniques to detect encrypted attacks without relying on decryption.
5. **SWIFTAgent**: Monitors SWIFT messaging logs to ensure Nepal Rastra Bank (NRB) network compliance (and similar isolation standards).
6. **ZeekAgent**: Handles generic network monitoring data streaming from Zeek endpoints.
7. **SuricataAgent**: Handles signature-level events produced by Suricata.
8. **SyslogAgent**: Classifies Linux/Unix infrastructure standard logging to discover infrastructural anomalies.
9. **ATMAgent**: Detects fraudulent transaction requests across the ATM switch systems.
10. **CoreBankingAgent**: Investigates internal breaches mapping back to the core banking environment.

#### Operational & Support Agents (3)
11. **AlertAgent**: Ingests anomalies and generates severity-based alerts for the SOC.
12. **CorrelationAgent**: Orchestrates multi-signal fusion. It correlates events across all 10 detection agents and maps them to the MITRE ATT&CK framework (like identifying *Lateral Movement* when `Packet`, `Flow`, and `Behavior` anomalies occur simultaneously).
13. **ResponseAgent**: Carries out automated mitigation responses, potentially executing API-driven ACL drops on network firewalls.

### Workflow
1. **Data Ingest**: Raw data (PCAP, NetFlow, event logs) is ingested natively or streamed using Kafka.
2. **Feature Extraction**: Fields are extracted (e.g., failed logins, JA3 hashes).
3. **Prediction Engine**: The Unsupervised ML model (Isolation Forest) evaluates the inputs against normal system baselines.
4. **Correlation & Alerting**: Aggregated anomalies are parsed to identify advanced persistent threats (APTs).
5. **Auto-Containment**: `ResponseAgent` quarantines threats while `ElasticShipper` logs the lifecycle for visualizing on the Kibana Dashboard.

---
## Getting Started & Using the Project

It has been designed to be incredibly easy to invoke to allow plug-and-play local development and testing.

### System & Environment Requirements
If you want to use it, you will require:
* **Python 3.11+** installed.
* **Elasticsearch & Kibana** if using the visual dashboard (or Docker to run them seamlessly).
* The **Raw Dataset** (Due to Github file size limits, the primary 717 MB `cicids2017_cleaned.csv` is not in this repository. Please download it below).

### Getting the Dataset
You will need traffic datasets to fully test the pipeline capabilities. 
* Download the Primary Dataset from Kaggle:
  [CICIDS2017 Cleaned Dataset](https://www.kaggle.com/datasets/ericanacletoribeiro/cicids2017-cleaned-and-preprocessed?resource=download)
* Place the file at `sentinels_of_the_network/data/cicids2017_cleaned.csv`.
* (Sample files for other agents are already included in the `data/` folder).

### Easy Setup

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

### 2. Open Dashboard & Docker Usage (Optional)
Analytics are shipped to Elasticsearch by default. A `docker-compose.yml` file is provided to spin up your visualization backend stack.
```bash
cd sentinels_of_the_network

# Start your backend infrastructure (Elasticsearch, Kibana, Kafka, Zookeeper)
docker-compose up -d
```
* **Kibana SIEM Dashboard**: Available at `http://localhost:5601`.
* **Standalone Flask SOC UI**: You can also use the lightweight built-in dashboard instead:
  ```bash
  python -m elastic.soc_dashboard
  # Dashboard will be live at: http://localhost:8888
  ```

---
## Looking Ahead: Future Improvements

This codebase is actively in the **Development Stage**. To bring this fully to production, contributions or improvements in the following areas are needed:
1. **Model Training & Drifting**: Integrate scripts that actively retrain the Isolation Forests upon false-positive SOC corrections over continuous epochs.
2. **Active Network Quarantine Actions**: Currently, the response agent produces CLI logic. Enhancing this to utilize direct vendor API (e.g., Palo Alto / Cisco Firepower APIs) to actively block IPs in production space.
3. **Containerizing the Core Applications**: Providing a Dockerfile for the Python agents to sit fully contained in a Kubernetes cluster deployment.
4. **Integration with Production Streaming**: Tying ingestion sources seamlessly to enterprise tools via robust Flink/Kafka ingestion architecture.
