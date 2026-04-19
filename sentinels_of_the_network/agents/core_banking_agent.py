# ─────────────────────────────────────────────
# Sentinels of the Network — Core Banking Agent
# Monitors Pumori/Pumori+ CBS event logs
# Detects unauthorized CBS access and fraud
# ─────────────────────────────────────────────

import pandas as pd
from sklearn.ensemble import IsolationForest
from config.settings import CORE_BANKING_PATH, CONTAMINATION, RANDOM_STATE


class CoreBankingAgent:
    """
    Pumori/Pumori+ Core Banking System Agent.
    Monitors CBS event logs for:
    - AFTER_HOURS_CBS  : CBS access outside 06:00-22:00
    - UNAUTH_SWIFT     : SWIFT module access without approval
    - MASS_EXPORT      : bulk data export events
    - FAILED_LOGIN     : repeated CBS login failures
    - SCHEMA_ACCESS    : direct DB schema access attempt
    - HIGH_VALUE_TXN   : large transactions without approval
    """

    BUSINESS_START = 6
    BUSINESS_END   = 22
    HIGH_VALUE_NPR = 1000000

    def __init__(self, filepath: str):
        self.filepath = filepath
        self.df       = None
        print(f"[CoreBankingAgent] Initialized | source: {filepath}")

    def load(self):
        print("[CoreBankingAgent] Loading Pumori CBS event data...")
        self.df = pd.read_csv(self.filepath)
        print(f"[CoreBankingAgent] Loaded {len(self.df)} CBS events")
        return self

    def detect_violations(self):
        print("[CoreBankingAgent] Checking CBS compliance rules...")

        def classify(row):
            hour     = int(row.get('hour', 12))
            module   = str(row.get('module', ''))
            action   = str(row.get('action', ''))
            amount   = float(row.get('amount_npr', 0))
            status   = str(row.get('status', ''))
            approved = str(row.get('approval_required', 'false')).lower()
            approver = str(row.get('approved_by', ''))
            records  = int(row.get('record_count', 0))
            after_hrs= str(row.get('is_after_hours', 'false')).lower() == 'true'

            tags = []
            if after_hrs and module in ('SWIFT_MODULE', 'ADMIN'):
                tags.append('AFTER_HOURS_CBS')
            if module == 'SWIFT_MODULE' and approved == 'true' and not approver:
                tags.append('UNAUTH_SWIFT')
            if records > 10000:
                tags.append('MASS_EXPORT')
            if status == 'FAILED' and action in ('LOGIN_ATTEMPT', 'DB_DUMP'):
                tags.append('FAILED_CBS_LOGIN')
            if action == 'SCHEMA_ACCESS':
                tags.append('SCHEMA_ACCESS')
            if amount >= self.HIGH_VALUE_NPR and approved == 'true' and not approver:
                tags.append('HIGH_VALUE_TXN')
            if after_hrs and records > 50:
                tags.append('AFTER_HOURS_BULK')

            return ' | '.join(tags) if tags else None

        self.df['violation_type'] = self.df.apply(classify, axis=1)
        count = self.df['violation_type'].notna().sum()
        print(f"[CoreBankingAgent] CBS violations: {count} events")
        return self

    def score(self):
        print("[CoreBankingAgent] Running Isolation Forest...")
        cols = ['amount_npr', 'record_count', 'session_duration_min', 'hour']
        avail = [c for c in cols if c in self.df.columns]
        X = self.df[avail].apply(pd.to_numeric, errors='coerce').fillna(0)
        model = IsolationForest(contamination=CONTAMINATION, random_state=RANDOM_STATE)
        self.df['anomaly_score'] = model.fit_predict(X)
        self.df['is_flagged'] = (
            (self.df['anomaly_score'] == -1) |
            (self.df['violation_type'].notna())
        )
        print(f"[CoreBankingAgent] Flagged: {self.df['is_flagged'].sum()} events")
        return self

    def get_flagged(self) -> pd.DataFrame:
        flagged = self.df[self.df['is_flagged']].copy()
        mask = flagged['violation_type'].isna()
        flagged.loc[mask, 'violation_type'] = 'CBS_ANOMALY'
        flagged['behavior_type'] = flagged['violation_type']
        flagged['source']        = 'CoreBankingAgent'
        print(f"[CoreBankingAgent] Returning {len(flagged)} flagged events")
        return flagged