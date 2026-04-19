# ─────────────────────────────────────────────
# Sentinels of the Network — Syslog Agent
# Parses standard syslog events from CBS,
# SWIFT gateway, ATM switch, and firewall
# ─────────────────────────────────────────────

import pandas as pd
from sklearn.ensemble import IsolationForest
from config.settings import SYSLOG_PATH, CONTAMINATION, RANDOM_STATE


class SyslogAgent:
    """
    Syslog Event Agent.
    Parses syslog from:
    - Pumori/Pumori+ CBS
    - SWIFT Gateway
    - ATM Switch
    - NRB Firewall
    Detects:
    - AUTH_FAILURE brute force
    - PRIV_ESCALATION events
    - SWIFT_ALERT off-hours
    - ATM_FRAUD patterns
    - CBS_AFTER_HOURS access
    - FW_BLOCK policy violations
    """

    CRITICAL_EVENTS = {
        'AUTH_FAILURE', 'PRIV_ESCALATION', 'SWIFT_ALERT',
        'ATM_FRAUD', 'CBS_AFTER_HOURS', 'FW_BLOCK',
        'DB_ACCESS_DENIED',
    }

    def __init__(self, filepath: str):
        self.filepath = filepath
        self.df       = None
        print(f"[SyslogAgent] Initialized | source: {filepath}")

    def load(self):
        print("[SyslogAgent] Loading syslog data...")
        self.df = pd.read_csv(self.filepath)
        print(f"[SyslogAgent] Loaded {len(self.df)} syslog events")
        return self

    def classify_events(self):
        print("[SyslogAgent] Classifying syslog events...")

        def classify(row):
            event   = str(row.get('event_type', ''))
            sev     = str(row.get('severity', 'INFO'))
            msg     = str(row.get('message', ''))

            if event in self.CRITICAL_EVENTS:
                if event in ('SWIFT_ALERT', 'PRIV_ESCALATION'):
                    return event, 'CRITICAL'
                elif event in ('ATM_FRAUD', 'FW_BLOCK'):
                    return event, 'HIGH'
                elif sev in ('CRITICAL', 'ERROR'):
                    return event, 'HIGH'
                return event, 'MEDIUM'
            elif sev == 'CRITICAL':
                return 'SYSLOG_CRITICAL', 'HIGH'
            return None, None

        results = self.df.apply(classify, axis=1, result_type='expand')
        self.df['event_class'] = results[0]
        self.df['event_sev']   = results[1]

        count = self.df['event_class'].notna().sum()
        print(f"[SyslogAgent] Flagged events: {count}")
        return self

    def score(self):
        print("[SyslogAgent] Running Isolation Forest...")
        # Encode severity numerically
        sev_map = {'INFO': 0, 'WARNING': 1, 'ERROR': 2, 'CRITICAL': 3}
        self.df['sev_numeric'] = self.df['severity'].map(sev_map).fillna(0)
        self.df['hour_numeric'] = pd.to_datetime(
            self.df['timestamp'], errors='coerce'
        ).dt.hour.fillna(12)

        X = self.df[['sev_numeric', 'hour_numeric']].fillna(0)
        model = IsolationForest(contamination=CONTAMINATION, random_state=RANDOM_STATE)
        self.df['anomaly_score'] = model.fit_predict(X)
        self.df['is_flagged'] = (
            (self.df['anomaly_score'] == -1) |
            (self.df['event_class'].notna())
        )
        print(f"[SyslogAgent] Flagged: {self.df['is_flagged'].sum()} events")
        return self

    def get_flagged(self) -> pd.DataFrame:
        flagged = self.df[self.df['is_flagged']].copy()
        mask = flagged['event_class'].isna()
        flagged.loc[mask, 'event_class'] = 'SYSLOG_ANOMALY'
        flagged.loc[mask, 'event_sev']   = 'MEDIUM'
        flagged['behavior_type'] = flagged['event_class']
        flagged['source']        = 'SyslogAgent'
        print(f"[SyslogAgent] Returning {len(flagged)} flagged events")
        return flagged