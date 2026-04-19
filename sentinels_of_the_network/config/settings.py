# ─────────────────────────────────────────────
# Sentinels of the Network — Settings
# All configuration values live here
# ─────────────────────────────────────────────

# Data sources
FLOW_DATA_PATH   = 'data/cicids2017_cleaned.csv'  # swap for NetFlow file later
PACKET_DATA_PATH = 'data/cicids2017_cleaned.csv' # swap for packet capture file later
BEHAVIOR_DATA_PATH  = 'data/sample_behavior.csv' # placeholder for future behavior-based agent

# Isolation Forest
CONTAMINATION    = 0.05   # expected % of anomalies in data
RANDOM_STATE     = 42

# Alert Agent
ALERT_THRESHOLD  = 10     # anomaly count above this = HIGH severity
BEHAVIOR_THRESHOLD  = 3   # fewer users so lower threshold

# ── Log Output Paths ───────────────────────────
ANOMALY_LOG_PATH         = 'logs/anomalies.csv'
ALERT_LOG_PATH           = 'logs/alerts.log'
CORRELATION_REPORT_PATH  = 'logs/correlation_report.txt'
STREAM_LOG_PATH          = 'logs/stream_events.log'    

# ── Kafka Settings ─────────────────────────────  
KAFKA_BROKER             = 'localhost:9092'
KAFKA_TOPIC_NETWORK      = 'network-events'
KAFKA_TOPIC_BEHAVIOR     = 'behavior-events'
KAFKA_TOPIC_ALERTS       = 'ids-alerts'
KAFKA_CONSUMER_GROUP     = 'sentinels-group'

# ── Flink / Stream Processing ────────────────── 
STREAM_WINDOW_SECONDS    = 5      # process events every N seconds
STREAM_BATCH_SIZE        = 20     # max events per window
STREAM_ANOMALY_THRESHOLD = 0.05   # contamination rate for streaming

# ── Response Agent ───────────────────────────── 
RESPONSE_LOG_PATH        = 'logs/response_actions.log'
AUTO_ISOLATE_THRESHOLD   = 'HIGH'    # isolate on HIGH or CRITICAL
BLOCKED_IPS_PATH         = 'logs/blocked_ips.txt'

# ── Elasticsearch / Kibana ───────────────────── 
ES_HOST                  = 'http://localhost:9200'
KIBANA_HOST              = 'http://localhost:5601'
ES_INDEX_ANOMALIES       = 'sentinels-anomalies'
ES_INDEX_ALERTS          = 'sentinels-alerts'
ES_INDEX_BEHAVIOR        = 'sentinels-behavior'
ES_INDEX_CORRELATION     = 'sentinels-correlation'
ES_INDEX_RESPONSE        = 'sentinels-response'
ES_INDEX_STREAM          = 'sentinels-stream'

# ── TLS Agent ──────────────────────────────────
TLS_DATA_PATH    = 'data/sample_tls_traffic.csv'
JA3_BLACKLIST_PATH = 'data/ja3_blacklist.json'

# ── SWIFT Agent ──────────────────────────────── 
SWIFT_DATA_PATH     = 'data/sample_swift_traffic.csv'
SWIFT_SEGMENTS_PATH = 'data/swift_network_segments.json'

# ── New data sources ───────────────────────────
ZEEK_LOG_PATH        = 'data/sample_zeek_logs.csv'
SURICATA_LOG_PATH    = 'data/sample_suricata_logs.csv'
SYSLOG_PATH          = 'data/sample_syslog.csv'
NETFLOW_PATH         = 'data/sample_netflow.csv'
ATM_DATA_PATH        = 'data/sample_atm_switch.csv'
CORE_BANKING_PATH    = 'data/sample_core_banking.csv'