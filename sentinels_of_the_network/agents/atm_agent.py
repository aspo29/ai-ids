# ─────────────────────────────────────────────
# Sentinels of the Network — ATM Agent
# Monitors ATM switch transaction logs
# Detects fraud patterns and policy violations
# ─────────────────────────────────────────────

import pandas as pd
from sklearn.ensemble import IsolationForest
from config.settings import ATM_DATA_PATH, CONTAMINATION, RANDOM_STATE


class ATMAgent:
    """
    ATM Switch Fraud Detection Agent.
    Detects:
    - OFF_HOURS_ATM   : transactions between midnight-6am
    - HIGH_VELOCITY   : card used many times in short period
    - CARD_FRAUD      : multiple failed PIN attempts
    - INTL_SUSPICIOUS : unexpected international card usage
    - UNKNOWN_ISSUER  : transactions from unknown banks
    """

    def __init__(self, filepath: str):
        self.filepath = filepath
        self.df       = None
        print(f"[ATMAgent] Initialized | source: {filepath}")

    def load(self):
        print("[ATMAgent] Loading ATM switch transaction data...")
        self.df = pd.read_csv(self.filepath)
        print(f"[ATMAgent] Loaded {len(self.df)} ATM transactions")
        return self

    def detect_fraud(self):
        print("[ATMAgent] Running ATM fraud detection rules...")

        def classify(row):
            hour     = int(row.get('hour', 12))
            velocity = int(row.get('velocity_count', 1))
            failed   = int(row.get('failed_attempts', 0))
            intl     = str(row.get('is_international', 'false')).lower() == 'true'
            issuer   = str(row.get('issuer_id', ''))
            suspect  = str(row.get('suspect', 'false')).lower() == 'true'
            amount   = float(row.get('amount_npr', 0))

            tags = []
            if hour < 6 or hour == 0:          tags.append('OFF_HOURS_ATM')
            if velocity > 10:                   tags.append('HIGH_VELOCITY_ATM')
            if failed >= 3:                     tags.append('CARD_FRAUD')
            if intl and issuer == 'UNKNOWN':    tags.append('INTL_SUSPICIOUS')
            if suspect:                         tags.append('ATM_SUSPECTED')
            if amount > 50000 and hour < 6:     tags.append('HIGH_VALUE_ATM')

            return ' | '.join(tags) if tags else None

        self.df['fraud_type'] = self.df.apply(classify, axis=1)
        count = self.df['fraud_type'].notna().sum()
        print(f"[ATMAgent] Fraud flags: {count} transactions")
        return self

    def score(self):
        print("[ATMAgent] Running Isolation Forest on ATM features...")
        cols = ['amount_npr', 'failed_attempts', 'velocity_count', 'hour']
        avail = [c for c in cols if c in self.df.columns]
        X = self.df[avail].apply(pd.to_numeric, errors='coerce').fillna(0)
        model = IsolationForest(contamination=CONTAMINATION, random_state=RANDOM_STATE)
        self.df['anomaly_score'] = model.fit_predict(X)
        self.df['is_flagged'] = (
            (self.df['anomaly_score'] == -1) |
            (self.df['fraud_type'].notna())
        )
        print(f"[ATMAgent] Flagged: {self.df['is_flagged'].sum()} transactions")
        return self

    def get_flagged(self) -> pd.DataFrame:
        flagged = self.df[self.df['is_flagged']].copy()
        mask = flagged['fraud_type'].isna()
        flagged.loc[mask, 'fraud_type'] = 'ATM_ANOMALY'
        flagged['behavior_type'] = flagged['fraud_type']
        flagged['source']        = 'ATMAgent'
        print(f"[ATMAgent] Returning {len(flagged)} flagged transactions")
        return flagged