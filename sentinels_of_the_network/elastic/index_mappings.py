# ─────────────────────────────────────────────
# Sentinels of the Network — Index Mappings
# Defines Elasticsearch field types for each index
# ─────────────────────────────────────────────

from config.settings import (
    ES_INDEX_ANOMALIES,
    ES_INDEX_ALERTS,
    ES_INDEX_BEHAVIOR,
    ES_INDEX_CORRELATION,
    ES_INDEX_RESPONSE,
    ES_INDEX_STREAM,
)

# Shared timestamp + keyword settings
_BASE = {
    "settings": {
        "number_of_shards"  : 1,
        "number_of_replicas": 0
    }
}

MAPPINGS = {

    # ── Anomalies from Packet + Flow agents ───
    ES_INDEX_ANOMALIES: {
        **_BASE,
        "mappings": {
            "properties": {
                "@timestamp"    : {"type": "date"},
                "source"        : {"type": "keyword"},
                "anomaly_score" : {"type": "integer"},
                "agent"         : {"type": "keyword"},
                "severity"      : {"type": "keyword"},
            }
        }
    },

    # ── SOC alerts from AlertAgent ─────────────
    ES_INDEX_ALERTS: {
        **_BASE,
        "mappings": {
            "properties": {
                "@timestamp"    : {"type": "date"},
                "severity"      : {"type": "keyword"},
                "source_agent"  : {"type": "keyword"},
                "anomaly_count" : {"type": "integer"},
                "threshold"     : {"type": "integer"},
                "action"        : {"type": "text"},
                "message"       : {"type": "text"},
            }
        }
    },

    # ── Behavior events from BehaviorAgent ─────
    ES_INDEX_BEHAVIOR: {
        **_BASE,
        "mappings": {
            "properties": {
                "@timestamp"        : {"type": "date"},
                "user_id"           : {"type": "keyword"},
                "behavior_type"     : {"type": "keyword"},
                "logon_hour"        : {"type": "integer"},
                "failed_logins"     : {"type": "integer"},
                "db_queries"        : {"type": "integer"},
                "privileged_actions": {"type": "integer"},
                "anomaly_score"     : {"type": "integer"},
                "severity"          : {"type": "keyword"},
            }
        }
    },

    # ── MITRE ATT&CK events from CorrelationAgent
    ES_INDEX_CORRELATION: {
        **_BASE,
        "mappings": {
            "properties": {
                "@timestamp"    : {"type": "date"},
                "agent"         : {"type": "keyword"},
                "entity"        : {"type": "keyword"},
                "stage"         : {"type": "keyword"},
                "tactic"        : {"type": "keyword"},
                "technique_id"  : {"type": "keyword"},
                "technique"     : {"type": "keyword"},
                "behavior_type" : {"type": "keyword"},
                "severity"      : {"type": "keyword"},
                "event_count"   : {"type": "integer"},
                "description"   : {"type": "text"},
            }
        }
    },

    # ── Isolation actions from ResponseAgent ───
    ES_INDEX_RESPONSE: {
        **_BASE,
        "mappings": {
            "properties": {
                "@timestamp"    : {"type": "date"},
                "entity"        : {"type": "keyword"},
                "ip_address"    : {"type": "ip"},
                "severity"      : {"type": "keyword"},
                "tactic"        : {"type": "keyword"},
                "action"        : {"type": "keyword"},
                "acl_rule"      : {"type": "text"},
            }
        }
    },

    # ── Stream window summaries from Flink ─────
    ES_INDEX_STREAM: {
        **_BASE,
        "mappings": {
            "properties": {
                "@timestamp"        : {"type": "date"},
                "window_number"     : {"type": "integer"},
                "network_events"    : {"type": "integer"},
                "behavior_events"   : {"type": "integer"},
                "network_flagged"   : {"type": "integer"},
                "behavior_flagged"  : {"type": "integer"},
                "total_flagged"     : {"type": "integer"},
                "chain_severity"    : {"type": "keyword"},
            }
        }
    },

    # Add these to the MAPPINGS dict

    'sentinels-tls': {
        **_BASE,
        "mappings": {"properties": {
            "@timestamp"     : {"type": "date"},
            "flow_id"        : {"type": "keyword"},
            "src_ip"         : {"type": "ip"},
            "dst_ip"         : {"type": "ip"},
            "ja3_hash"       : {"type": "keyword"},
            "ja3s_hash"      : {"type": "keyword"},
            "tls_threat_type": {"type": "keyword"},
            "matched_malware": {"type": "keyword"},
            "severity"       : {"type": "keyword"},
            "tls_version"    : {"type": "integer"},
            "bytes"          : {"type": "float"},
            "duration_sec"   : {"type": "float"},
            "sni"            : {"type": "keyword"},
            "source"         : {"type": "keyword"},
        }}
    },

    'sentinels-swift': {
        **_BASE,
        "mappings": {"properties": {
            "@timestamp"    : {"type": "date"},
            "msg_id"        : {"type": "keyword"},
            "src_zone"      : {"type": "keyword"},
            "dst_zone"      : {"type": "keyword"},
            "msg_type"      : {"type": "keyword"},
            "amount_usd"    : {"type": "float"},
            "hour"          : {"type": "integer"},
            "operator_id"   : {"type": "keyword"},
            "violation_type": {"type": "keyword"},
            "severity"      : {"type": "keyword"},
            "source"        : {"type": "keyword"},
        }}
    },

    'sentinels-zeek': {
        **_BASE,
        "mappings": {"properties": {
            "@timestamp"  : {"type": "date"},
            "src_ip"      : {"type": "keyword"},
            "dst_ip"      : {"type": "keyword"},
            "proto"       : {"type": "keyword"},
            "service"     : {"type": "keyword"},
            "alert_type"  : {"type": "keyword"},
            "alert_sev"   : {"type": "keyword"},
            "orig_bytes"  : {"type": "long"},
            "resp_bytes"  : {"type": "long"},
            "duration"    : {"type": "float"},
            "source"      : {"type": "keyword"},
        }}
    },

    'sentinels-suricata': {
        **_BASE,
        "mappings": {"properties": {
            "@timestamp"      : {"type": "date"},
            "src_ip"          : {"type": "keyword"},
            "dst_ip"          : {"type": "keyword"},
            "alert_signature" : {"type": "text"},
            "alert_category"  : {"type": "keyword"},
            "alert_type"      : {"type": "keyword"},
            "severity"        : {"type": "integer"},
            "action"          : {"type": "keyword"},
            "source"          : {"type": "keyword"},
        }}
    },

    'sentinels-syslog': {
        **_BASE,
        "mappings": {"properties": {
            "@timestamp"  : {"type": "date"},
            "hostname"    : {"type": "keyword"},
            "severity"    : {"type": "keyword"},
            "program"     : {"type": "keyword"},
            "event_type"  : {"type": "keyword"},
            "event_class" : {"type": "keyword"},
            "src_ip"      : {"type": "keyword"},
            "message"     : {"type": "text"},
            "source"      : {"type": "keyword"},
        }}
    },

    'sentinels-atm': {
        **_BASE,
        "mappings": {"properties": {
            "@timestamp"    : {"type": "date"},
            "terminal_id"  : {"type": "keyword"},
            "txn_type"     : {"type": "keyword"},
            "amount_npr"   : {"type": "float"},
            "hour"         : {"type": "integer"},
            "fraud_type"   : {"type": "keyword"},
            "velocity_count": {"type": "integer"},
            "failed_attempts": {"type": "integer"},
            "is_international": {"type": "boolean"},
            "source"       : {"type": "keyword"},
        }}
    },

    'sentinels-cbs': {
        **_BASE,
        "mappings": {"properties": {
            "@timestamp"     : {"type": "date"},
            "module"         : {"type": "keyword"},
            "user_id"        : {"type": "keyword"},
            "action"         : {"type": "keyword"},
            "amount_npr"     : {"type": "float"},
            "violation_type" : {"type": "keyword"},
            "is_after_hours" : {"type": "boolean"},
            "record_count"   : {"type": "integer"},
            "source"         : {"type": "keyword"},
        }}
    },
}