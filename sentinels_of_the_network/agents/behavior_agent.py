# ─────────────────────────────────────────────
# Sentinels of the Network — Behavior Agent
# UEBA — User and Entity Behavior Analytics
# Reads Windows Event Log data and flags suspicious
# user behavior using Isolation Forest
# ─────────────────────────────────────────────

import pandas as pd
from sklearn.ensemble import IsolationForest
from config.settings import CONTAMINATION, RANDOM_STATE


class BehaviorAgent:
    """
    UEBA Agent — monitors user and entity behavior.

    Detects:
    - Insider threats (off-hours access, mass data access)
    - Credential abuse (excessive failed logins)
    - Privilege misuse (high privileged_actions count)

    Data source: Windows Event Logs (4624 / 4625 / 4672)
    """

    # ── Behavior type classification rules ────
    BEHAVIOR_RULES = {
        'CREDENTIAL_ABUSE' : lambda r: r['failed_logins']       > 5,
        'PRIVILEGE_MISUSE' : lambda r: r['privileged_actions']   > 10,
        'INSIDER_THREAT'   : lambda r: (r['logon_hour'] < 6 or
                                        r['logon_hour'] > 22) and
                                        r['db_queries']          > 100,
    }

    def __init__(self, filepath):
        self.filepath = filepath
        self.df       = None
        self.flagged  = None
        print(f"[BehaviorAgent] Initialized | source: {filepath}")


    # ── Step 6.3: Load Windows Event Log CSV ──
    def load(self):
        print("[BehaviorAgent] Loading Windows Event Log data...")
        self.df = pd.read_csv(self.filepath)
        print(f"[BehaviorAgent] Loaded {len(self.df)} event records")
        print(f"[BehaviorAgent] Columns: {list(self.df.columns)}")
        return self


    # ── Step 6.4: Clean and select features ───
    def clean(self):
        print("[BehaviorAgent] Cleaning data...")

        # Keep only numeric columns for ML scoring
        numeric_cols = self.df.select_dtypes(include='number').columns.tolist()
        self.df      = self.df.dropna(subset=numeric_cols)

        print(f"[BehaviorAgent] Clean rows : {len(self.df)}")
        print(f"[BehaviorAgent] Features   : {numeric_cols}")
        return self


    # ── Step 6.5: Engineer behavioral features ─
    def engineer_features(self):
        print("[BehaviorAgent] Engineering behavioral features...")

        df = self.df.copy()

        # After-hours flag — login outside 8am to 6pm
        df['after_hours'] = df['logon_hour'].apply(
            lambda h: 1 if (h < 8 or h > 18) else 0
        )

        # Suspicion score — simple weighted sum for context
        df['suspicion_score'] = (
            df['failed_logins']      * 2 +
            df['privileged_actions'] * 3 +
            df['after_hours']        * 5 +
            df['remote_logins']      * 2
        )

        self.df = df
        print("[BehaviorAgent] Feature engineering complete")
        return self


    # ── Step 6.6: Run Isolation Forest ────────
    def score(self):
        print("[BehaviorAgent] Running Isolation Forest...")

        # Select numeric feature columns for model input
        feature_cols = [
            'logon_hour',
            'failed_logins',
            'db_queries',
            'files_accessed',
            'privileged_actions',
            'remote_logins',
            'bytes_transferred',
            'session_duration_min',
            'after_hours',
            'suspicion_score'
        ]

        # Only use columns that actually exist in the data
        available = [c for c in feature_cols if c in self.df.columns]
        X         = self.df[available].fillna(0)

        model = IsolationForest(
            contamination=CONTAMINATION,
            random_state=RANDOM_STATE
        )

        self.df                  = self.df.copy()
        self.df['anomaly_score'] = model.fit_predict(X)

        count = len(self.df[self.df['anomaly_score'] == -1])
        print(f"[BehaviorAgent] Scoring done | Anomalies found: {count}")
        return self


    # ── Step 6.7: Tag each flagged row ────────
    def tag_behavior(self):
        print("[BehaviorAgent] Tagging behavior types...")

        def classify(row):
            tags = []
            for label, rule in self.BEHAVIOR_RULES.items():
                try:
                    if rule(row):
                        tags.append(label)
                except Exception:
                    pass
            return ' | '.join(tags) if tags else 'ANOMALOUS_BEHAVIOR'

        flagged               = self.df[self.df['anomaly_score'] == -1].copy()
        flagged['behavior_type'] = flagged.apply(classify, axis=1)
        flagged['source']        = 'BehaviorAgent'
        self.flagged             = flagged

        print(f"[BehaviorAgent] Behavior tags applied to {len(flagged)} rows")
        return self


    # ── Step 6.8: Return flagged rows ─────────
    def get_flagged(self):
        if self.flagged is None:
            print("[BehaviorAgent] WARNING: tag_behavior() not called yet")
            return pd.DataFrame()

        print(f"[BehaviorAgent] Returning {len(self.flagged)} flagged users")
        return self.flagged