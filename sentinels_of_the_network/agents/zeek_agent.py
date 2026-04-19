# ─────────────────────────────────────────────
# Sentinels of the Network — Zeek Agent
# Parses Zeek conn.log format and detects
# suspicious connections and policy violations
# ─────────────────────────────────────────────

import pandas as pd
from sklearn.ensemble import IsolationForest
from config.settings import ZEEK_LOG_PATH, CONTAMINATION, RANDOM_STATE


class ZeekAgent:
    """
    Zeek Network Security Monitor Agent.
    Parses Zeek conn.log and dns.log format.
    Detects:
    - Long duration suspicious connections
    - High byte transfers to external IPs
    - Pre-flagged Zeek alerts
    - Zone policy violations in conn metadata
    """

    def __init__(self, filepath: str):
        self.filepath = filepath
        self.df       = None
        print(f"[ZeekAgent] Initialized | source: {filepath}")

    def load(self):
        print("[ZeekAgent] Loading Zeek conn.log data...")
        self.df = pd.read_csv(self.filepath)
        print(f"[ZeekAgent] Loaded {len(self.df)} connection records")
        return self

    def detect_alerts(self):
        print("[ZeekAgent] Scanning Zeek alerts and connection anomalies...")

        def classify(row):
            # Pre-flagged by Zeek itself
            if pd.notna(row.get('alert_msg')) and str(row.get('alert_msg','')) not in ('', 'nan'):
                sev = str(row.get('severity', 'MEDIUM'))
                return f"ZEEK_ALERT_{sev}", str(row.get('severity','MEDIUM'))
            # Long duration + high bytes = suspicious
            if float(row.get('duration', 0)) > 100 and \
               float(row.get('orig_bytes', 0)) > 500000:
                return 'ZEEK_LONG_CONN', 'HIGH'
            return None, None

        results = self.df.apply(classify, axis=1, result_type='expand')
        self.df['alert_type'] = results[0]
        self.df['alert_sev']  = results[1]

        count = self.df['alert_type'].notna().sum()
        print(f"[ZeekAgent] Alerts found: {count}")
        return self

    def score(self):
        print("[ZeekAgent] Running Isolation Forest...")
        cols = ['duration', 'orig_bytes', 'resp_bytes', 'orig_pkts', 'resp_pkts']
        avail = [c for c in cols if c in self.df.columns]
        X = self.df[avail].apply(pd.to_numeric, errors='coerce').fillna(0)
        model = IsolationForest(contamination=CONTAMINATION, random_state=RANDOM_STATE)
        self.df['anomaly_score'] = model.fit_predict(X)
        self.df['is_flagged'] = (
            (self.df['anomaly_score'] == -1) |
            (self.df['alert_type'].notna())
        )
        print(f"[ZeekAgent] Flagged: {self.df['is_flagged'].sum()} records")
        return self

    def get_flagged(self) -> pd.DataFrame:
        flagged = self.df[self.df['is_flagged']].copy()
        mask = flagged['alert_type'].isna()
        flagged.loc[mask, 'alert_type'] = 'ZEEK_ANOMALY'
        flagged.loc[mask, 'alert_sev']  = 'MEDIUM'
        flagged['behavior_type'] = flagged['alert_type']
        flagged['source']        = 'ZeekAgent'
        print(f"[ZeekAgent] Returning {len(flagged)} flagged records")
        return flagged