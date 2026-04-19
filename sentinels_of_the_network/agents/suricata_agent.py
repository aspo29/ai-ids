# ─────────────────────────────────────────────
# Sentinels of the Network — Suricata Agent
# Parses Suricata EVE JSON/CSV alert format
# Maps signatures to MITRE ATT&CK techniques
# ─────────────────────────────────────────────

import pandas as pd
from sklearn.ensemble import IsolationForest
from config.settings import SURICATA_LOG_PATH, CONTAMINATION, RANDOM_STATE


class SuricataAgent:
    """
    Suricata IDS Alert Agent.
    Parses Suricata EVE alert format.
    Detects:
    - Malware C2 signatures
    - Exploit attempts
    - Policy violations
    - Network scans
    Severity 1 = CRITICAL, 2 = HIGH, 3 = MEDIUM
    """

    SEV_MAP = {1: 'CRITICAL', 2: 'HIGH', 3: 'MEDIUM', 4: 'LOW'}

    def __init__(self, filepath: str):
        self.filepath = filepath
        self.df       = None
        print(f"[SuricataAgent] Initialized | source: {filepath}")

    def load(self):
        print("[SuricataAgent] Loading Suricata EVE alert data...")
        self.df = pd.read_csv(self.filepath)
        print(f"[SuricataAgent] Loaded {len(self.df)} alert records")
        return self

    def classify_alerts(self):
        print("[SuricataAgent] Classifying Suricata alerts...")

        def classify(row):
            action = str(row.get('action', '')).lower()
            sev    = int(row.get('severity', 3))
            cat    = str(row.get('alert_category', ''))
            sig    = str(row.get('alert_signature', ''))

            if action != 'alert':
                return None, None

            # Map category to behavior type
            if 'Malware' in cat or 'Trojan' in cat:
                return 'SURICATA_MALWARE', self.SEV_MAP.get(sev, 'MEDIUM')
            elif 'Policy' in cat:
                return 'SURICATA_POLICY', self.SEV_MAP.get(sev, 'MEDIUM')
            elif 'Exploit' in cat or 'Attack' in cat:
                return 'SURICATA_EXPLOIT', self.SEV_MAP.get(sev, 'MEDIUM')
            elif 'Scan' in cat:
                return 'SURICATA_SCAN', self.SEV_MAP.get(sev, 'MEDIUM')
            elif sev <= 2:
                return 'SURICATA_ALERT', self.SEV_MAP.get(sev, 'HIGH')
            return None, None

        results = self.df.apply(classify, axis=1, result_type='expand')
        self.df['alert_type'] = results[0]
        self.df['alert_sev']  = results[1]

        count = self.df['alert_type'].notna().sum()
        print(f"[SuricataAgent] Classified {count} alerts")
        return self

    def score(self):
        print("[SuricataAgent] Running Isolation Forest...")
        cols = ['flow_pkts_toserver', 'flow_pkts_toclient',
                'flow_bytes_toserver', 'flow_bytes_toclient']
        avail = [c for c in cols if c in self.df.columns]
        X = self.df[avail].apply(pd.to_numeric, errors='coerce').fillna(0)
        model = IsolationForest(contamination=CONTAMINATION, random_state=RANDOM_STATE)
        self.df['anomaly_score'] = model.fit_predict(X)
        self.df['is_flagged'] = (
            (self.df['anomaly_score'] == -1) |
            (self.df['alert_type'].notna())
        )
        print(f"[SuricataAgent] Flagged: {self.df['is_flagged'].sum()} records")
        return self

    def get_flagged(self) -> pd.DataFrame:
        flagged = self.df[self.df['is_flagged']].copy()
        mask = flagged['alert_type'].isna()
        flagged.loc[mask, 'alert_type'] = 'SURICATA_ANOMALY'
        flagged.loc[mask, 'alert_sev']  = 'MEDIUM'
        flagged['behavior_type'] = flagged['alert_type']
        flagged['source']        = 'SuricataAgent'
        print(f"[SuricataAgent] Returning {len(flagged)} flagged records")
        return flagged