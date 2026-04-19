# ─────────────────────────────────────────────
# Sentinels of the Network — Elastic Shipper
# Ships all agent outputs to Elasticsearch
# ─────────────────────────────────────────────

import pandas as pd
from datetime import datetime, timezone
from elastic.elastic_client import ElasticClient
from config.settings import (
    ES_INDEX_ANOMALIES,
    ES_INDEX_ALERTS,
    ES_INDEX_BEHAVIOR,
    ES_INDEX_CORRELATION,
    ES_INDEX_RESPONSE,
    ES_INDEX_STREAM,
)


def _now() -> str:
    """ISO8601 timestamp for Elasticsearch @timestamp field."""
    return datetime.now(timezone.utc).isoformat()


class ElasticShipper:
    """
    Ships all Sentinels agent output to Elasticsearch.
    Each method corresponds to one agent's output type.
    Safe to call even if Elasticsearch is not running —
    it will print a warning and skip silently.
    """

    def __init__(self):
        self.es = ElasticClient()
        if not self.es.is_connected():
            print("[ElasticShipper] WARNING: Running without Elasticsearch — data will not be shipped")


    # ── Ship anomalies (Packet + Flow agents) ─
    def ship_anomalies(self, flagged_df: pd.DataFrame, agent_name: str):
        if not self.es.is_connected() or flagged_df.empty:
            return

        docs = []
        for _, row in flagged_df.iterrows():
            doc = row.to_dict()
            doc['@timestamp'] = _now()
            doc['agent']      = agent_name
            # Convert NaN to None for JSON safety
            doc = {k: (None if isinstance(v, float) and v != v else v)
                   for k, v in doc.items()}
            docs.append(doc)

        self.es.bulk_index(ES_INDEX_ANOMALIES, docs)
        print(f"[ElasticShipper] Shipped {len(docs)} anomalies → {ES_INDEX_ANOMALIES}")


    # ── Ship SOC alert ─────────────────────────
    def ship_alert(self, severity: str, agent_name: str,
                   anomaly_count: int, action: str):
        if not self.es.is_connected():
            return

        doc = {
            '@timestamp'   : _now(),
            'severity'     : severity,
            'source_agent' : agent_name,
            'anomaly_count': anomaly_count,
            'threshold'    : 10,
            'action'       : action,
            'message'      : f"SOC Alert from {agent_name} — {anomaly_count} anomalies detected",
        }

        self.es.index(ES_INDEX_ALERTS, doc)
        print(f"[ElasticShipper] Shipped alert → {ES_INDEX_ALERTS}")


    # ── Ship behavior events ───────────────────
    def ship_behavior(self, flagged_df: pd.DataFrame):
        if not self.es.is_connected() or flagged_df.empty:
            return

        docs = []
        for _, row in flagged_df.iterrows():
            doc = {
                '@timestamp'        : _now(),
                'user_id'           : str(row.get('user_id',           'unknown')),
                'behavior_type'     : str(row.get('behavior_type',     'UNKNOWN')),
                'logon_hour'        : int(row.get('logon_hour',        0)),
                'failed_logins'     : int(row.get('failed_logins',     0)),
                'db_queries'        : int(row.get('db_queries',        0)),
                'privileged_actions': int(row.get('privileged_actions',0)),
                'anomaly_score'     : int(row.get('anomaly_score',    -1)),
                'severity'          : 'HIGH',
            }
            docs.append(doc)

        self.es.bulk_index(ES_INDEX_BEHAVIOR, docs)
        print(f"[ElasticShipper] Shipped {len(docs)} behavior events → {ES_INDEX_BEHAVIOR}")


    # ── Ship MITRE ATT&CK correlation events ──
    def ship_correlation(self, correlated_events: list, chain_severity: str):
        if not self.es.is_connected() or not correlated_events:
            return

        docs = []
        for event in correlated_events:
            doc = {
                '@timestamp'   : _now(),
                'agent'        : event.get('agent',         'unknown'),
                'entity'       : event.get('user_or_flow',  'unknown'),
                'stage'        : event.get('stage',         'unknown'),
                'tactic'       : event.get('tactic',        'unknown'),
                'technique_id' : event.get('technique_id',  'T0000'),
                'technique'    : event.get('technique',     'unknown'),
                'behavior_type': event.get('behavior_type', 'N/A'),
                'severity'     : event.get('severity',      chain_severity),
                'event_count'  : event.get('count',         1),
                'description'  : event.get('description',   ''),
            }
            docs.append(doc)

        self.es.bulk_index(ES_INDEX_CORRELATION, docs)
        print(f"[ElasticShipper] Shipped {len(docs)} correlation events → {ES_INDEX_CORRELATION}")


    # ── Ship isolation/response actions ────────
    def ship_response(self, action: dict):
        if not self.es.is_connected():
            return

        doc = {
            '@timestamp' : _now(),
            'entity'     : action.get('entity',   'unknown'),
            'ip_address' : action.get('ip',        '0.0.0.0'),
            'severity'   : action.get('severity',  'UNKNOWN'),
            'tactic'     : action.get('tactic',    'unknown'),
            'action'     : action.get('action',    'ISOLATED'),
            'acl_rule'   : action.get('acl_rule',  ''),
        }

        self.es.index(ES_INDEX_RESPONSE, doc)
        print(f"[ElasticShipper] Shipped response action → {ES_INDEX_RESPONSE}")


    # ── Ship Flink stream window summary ───────
    def ship_stream_window(self, window_number: int, net_events: int,
                           beh_events: int, net_flagged: int,
                           beh_flagged: int, chain_severity: str):
        if not self.es.is_connected():
            return

        doc = {
            '@timestamp'     : _now(),
            'window_number'  : window_number,
            'network_events' : net_events,
            'behavior_events': beh_events,
            'network_flagged': net_flagged,
            'behavior_flagged': beh_flagged,
            'total_flagged'  : net_flagged + beh_flagged,
            'chain_severity' : chain_severity,
        }

        self.es.index(ES_INDEX_STREAM, doc)
        print(f"[ElasticShipper] Shipped stream window {window_number} → {ES_INDEX_STREAM}")

    # ── Ship TLS fingerprint events ───────────
    def ship_tls(self, flagged_df: pd.DataFrame):
        if not self.es.is_connected() or flagged_df.empty:
            return
        docs = []
        for _, row in flagged_df.iterrows():
            docs.append({
                '@timestamp'     : _now(),
                'flow_id'        : str(row.get('flow_id',        'unknown')),
                'src_ip'         : str(row.get('src_ip',         'unknown')),
                'dst_ip'         : str(row.get('dst_ip',         'unknown')),
                'ja3_hash'       : str(row.get('ja3_hash',       '')),
                'ja3s_hash'      : str(row.get('ja3s_hash',      '')),
                'tls_threat_type': str(row.get('tls_threat_type','UNKNOWN')),
                'matched_malware': str(row.get('matched_malware','unknown')),
                'severity'       : str(row.get('tls_severity',   'MEDIUM')),
                'tls_version'    : int(row.get('tls_version',    0)),
                'bytes'          : float(row.get('bytes_transferred', 0)),
                'duration_sec'   : float(row.get('duration_sec', 0)),
                'sni'            : str(row.get('sni',            '')),
                'source'         : 'TLSAgent',
            })
        self.es.bulk_index('sentinels-tls', docs)
        print(f"[ElasticShipper] Shipped {len(docs)} TLS events → sentinels-tls")


    # ── Ship SWIFT compliance events ───────────
    def ship_swift(self, flagged_df: pd.DataFrame):
        if not self.es.is_connected() or flagged_df.empty:
            return
        docs = []
        for _, row in flagged_df.iterrows():
            docs.append({
                '@timestamp'    : _now(),
                'msg_id'        : str(row.get('msg_id',         'unknown')),
                'src_zone'      : str(row.get('src_zone',       'unknown')),
                'dst_zone'      : str(row.get('dst_zone',       'unknown')),
                'msg_type'      : str(row.get('msg_type',       'unknown')),
                'amount_usd'    : float(row.get('amount_usd',   0)),
                'hour'          : int(row.get('hour',           0)),
                'operator_id'   : str(row.get('operator_id',   'unknown')),
                'violation_type': str(row.get('violation_type','UNKNOWN')),
                'severity'      : 'CRITICAL',
                'source'        : 'SWIFTAgent',
            })
        self.es.bulk_index('sentinels-swift', docs)
        print(f"[ElasticShipper] Shipped {len(docs)} SWIFT events → sentinels-swift")


    # ── Ship generic agent events ──────────────
    def ship_generic(self, flagged_df: pd.DataFrame,
                     agent_name: str, index: str):
        if not self.es.is_connected() or flagged_df.empty:
            return
        docs = []
        for _, row in flagged_df.iterrows():
            doc = {'@timestamp': _now(), 'source': agent_name}
            for col in ['src_ip','dst_ip','behavior_type','severity',
                        'alert_type','event_class','fraud_type',
                        'violation_type','alert_sev','hostname',
                        'program','event_type','message']:
                if col in row and pd.notna(row[col]):
                    doc[col] = str(row[col])
            docs.append(doc)
        self.es.bulk_index(index, docs)
        print(f"[ElasticShipper] Shipped {len(docs)} events → {index}")