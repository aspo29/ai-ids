# ─────────────────────────────────────────────
# Sentinels of the Network — Flow Agent
# Step 14.3: Refactored NetFlow anomaly detector
# Reads flow-level metadata and flags anomalies
# ─────────────────────────────────────────────

import pandas as pd
from sklearn.ensemble import IsolationForest
from config.settings import CONTAMINATION, RANDOM_STATE


class FlowAgent:
    """
    Analyzes NetFlow / IPFIX traffic flow records.
    Uses statistical deviation via Isolation Forest
    to detect unusual flow patterns — high volume,
    unexpected connections, C2 beaconing behavior.
    """

    def __init__(self, filepath):
        self.filepath = filepath
        self.df       = None
        print(f"[FlowAgent] Initialized | source: {filepath}")


    # ── Load NetFlow CSV ──────────────────────
    def load(self):
        print("[FlowAgent] Loading NetFlow data...")
        self.df = pd.read_csv(self.filepath)
        print(f"[FlowAgent] Loaded {len(self.df)} flows")
        return self


    # ── Select numeric features / drop NaN ───
    def clean(self):
        print("[FlowAgent] Cleaning flow data...")
        numeric_cols = self.df.select_dtypes(include='number').columns.tolist()
        self.df      = self.df[numeric_cols].dropna()
        print(f"[FlowAgent] Clean rows: {len(self.df)} | Features: {numeric_cols}")
        return self


    # ── Run Isolation Forest scoring ──────────
    def score(self):
        print("[FlowAgent] Running Isolation Forest...")

        model = IsolationForest(
            contamination=CONTAMINATION,
            random_state=RANDOM_STATE
        )

        self.df                  = self.df.copy()
        self.df['anomaly_score'] = model.fit_predict(
            self.df.drop(columns=['anomaly_score'], errors='ignore')
        )

        count = len(self.df[self.df['anomaly_score'] == -1])
        print(f"[FlowAgent] Scoring done | Anomalies found: {count}")
        return self


    # ── Return only flagged flows ─────────────
    def get_flagged(self):
        flagged = self.df[self.df['anomaly_score'] == -1].copy()
        flagged['source'] = 'FlowAgent'
        print(f"[FlowAgent] Returning {len(flagged)} flagged flows")
        return flagged