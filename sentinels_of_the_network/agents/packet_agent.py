# ─────────────────────────────────────────────
# Sentinels of the Network — Packet Agent
# Step 14.1: Deep Packet Inspection simulation
# Reads packet-level data and flags anomalies
# ─────────────────────────────────────────────

import pandas as pd
from sklearn.ensemble import IsolationForest
from config.settings import CONTAMINATION, RANDOM_STATE


class PacketAgent:
    """
    Simulates Deep Packet Inspection (DPI).
    Reads packet-level CSV data, extracts numeric
    features, and uses Isolation Forest to flag
    suspicious packets — protocol anomalies,
    malformed headers, unusual payloads.
    """

    def __init__(self, filepath):
        self.filepath = filepath
        self.df       = None
        print(f"[PacketAgent] Initialized | source: {filepath}")


    # ── Load raw packet data ──────────────────
    def load(self):
        print("[PacketAgent] Loading packet data...")
        self.df = pd.read_csv(self.filepath)
        print(f"[PacketAgent] Loaded {len(self.df)} packets")
        return self


    # ── Select numeric features / drop NaN ───
    def clean(self):
        print("[PacketAgent] Cleaning packet data...")
        numeric_cols = self.df.select_dtypes(include='number').columns.tolist()
        self.df      = self.df[numeric_cols].dropna()
        print(f"[PacketAgent] Clean rows: {len(self.df)} | Features: {numeric_cols}")
        return self


    # ── Run Isolation Forest scoring ──────────
    def score(self):
        print("[PacketAgent] Running Isolation Forest...")

        model = IsolationForest(
            contamination=CONTAMINATION,
            random_state=RANDOM_STATE
        )

        self.df                  = self.df.copy()
        self.df['anomaly_score'] = model.fit_predict(
            self.df.drop(columns=['anomaly_score'], errors='ignore')
        )

        count = len(self.df[self.df['anomaly_score'] == -1])
        print(f"[PacketAgent] Scoring done | Anomalies found: {count}")
        return self


    # ── Return only flagged packets ───────────
    def get_flagged(self):
        flagged = self.df[self.df['anomaly_score'] == -1].copy()
        flagged['source'] = 'PacketAgent'
        print(f"[PacketAgent] Returning {len(flagged)} flagged packets")
        return flagged