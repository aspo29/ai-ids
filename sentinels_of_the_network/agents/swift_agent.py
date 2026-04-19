# ─────────────────────────────────────────────
# Sentinels of the Network — SWIFT Agent
# NRB banking network segment compliance monitor
# Detects unauthorized cross-zone traffic and
# SWIFT policy violations per NRB directives
# ─────────────────────────────────────────────

import json
import pandas as pd
from sklearn.ensemble import IsolationForest
from config.settings import (
    SWIFT_DATA_PATH,
    SWIFT_SEGMENTS_PATH,
    CONTAMINATION,
    RANDOM_STATE,
)


class SWIFTAgent:
    """
    SWIFT Network Compliance Agent.

    Monitors inter-zone traffic in NRB-regulated
    banking network segments and detects:

    - NRB_ZONE_VIOLATION  : unauthorized cross-zone traffic
    - SWIFT_UNAUTHORIZED  : non-approved system accessing SWIFT
    - OFF_HOURS_SWIFT     : SWIFT transactions outside business hours
    - HIGH_VALUE_ALERT    : unusually large transaction amounts
    - MASS_MESSAGE_BURST  : abnormal SWIFT message volume spike
    - CORE_BANKING_BREACH : unauthorized core banking access

    Compliance: NRB Directive 3/077, 6/075
                NRB Cybersecurity Framework 2079
                PCI-DSS (ATM zone)
    """

    # Business hours — NRB rule_006
    BUSINESS_HOURS = range(6, 22)

    # High value threshold USD
    HIGH_VALUE_USD = 500000

    # Max normal messages per session
    MAX_NORMAL_MSG = 10

    def __init__(self, filepath: str, segments_path: str):
        self.filepath      = filepath
        self.segments_path = segments_path
        self.df            = None
        self.flagged       = None
        self.segments      = self._load_segments()
        print(f"[SWIFTAgent] Initialized | source: {filepath}")
        print(f"[SWIFTAgent] Segments    | {len(self.segments)} NRB zones loaded")


    # ── Load NRB network segment config ───────
    def _load_segments(self) -> dict:
        try:
            with open(self.segments_path, 'r') as f:
                data = json.load(f)
            return data.get('segments', {})
        except FileNotFoundError:
            print(f"[SWIFTAgent] WARNING: segments file not found")
            return {}


    # ── Load SWIFT message flow data ──────────
    def load(self):
        print("[SWIFTAgent] Loading SWIFT message flow data...")
        self.df = pd.read_csv(self.filepath)
        print(f"[SWIFTAgent] Loaded {len(self.df)} SWIFT messages")
        return self


    # ── Classify each flow against NRB rules ──
    def detect_violations(self):
        """
        Checks each message against NRB segment
        policy rules and tags violations.
        """
        print("[SWIFTAgent] Checking NRB compliance rules...")

        violations = []

        for _, row in self.df.iterrows():
            src_zone = str(row.get('src_zone', ''))
            dst_zone = str(row.get('dst_zone', ''))
            hour     = int(row.get('hour',     12))
            amount   = float(row.get('amount_usd', 0))
            msg_count= int(row.get('msg_count', 1))
            authorized = str(row.get('authorized', 'true')).lower()
            flagged_reason = str(row.get('flagged_reason', ''))

            detected = []

            # ── NRB Rule 001 — USER_ZONE → SWIFT ─
            if src_zone == 'USER_ZONE' and dst_zone == 'SWIFT_ZONE':
                detected.append('NRB_ZONE_VIOLATION')

            # ── NRB Rule 002 — DMZ → CORE_BANKING ─
            if src_zone == 'INTERNET_DMZ' and dst_zone in (
                'CORE_BANKING_ZONE', 'SWIFT_ZONE'
            ):
                detected.append('CORE_BANKING_BREACH')

            # ── NRB Rule 004 — ATM → INTERNET ─────
            if src_zone == 'ATM_ZONE' and dst_zone == 'INTERNET_DMZ':
                detected.append('NRB_ZONE_VIOLATION')

            # ── ATM → SWIFT direct ─────────────────
            if src_zone == 'ATM_ZONE' and dst_zone == 'SWIFT_ZONE':
                detected.append('SWIFT_UNAUTHORIZED')

            # ── NRB Rule 005 — off-hours SWIFT ─────
            if (dst_zone == 'SWIFT_ZONE' or src_zone == 'SWIFT_ZONE') \
                    and hour not in self.BUSINESS_HOURS \
                    and authorized == 'false':
                detected.append('OFF_HOURS_SWIFT')

            # ── High value transaction ──────────────
            if amount >= self.HIGH_VALUE_USD and authorized == 'false':
                detected.append('HIGH_VALUE_ALERT')

            # ── Mass message burst ──────────────────
            if msg_count > self.MAX_NORMAL_MSG:
                detected.append('MASS_MESSAGE_BURST')

            # ── Teller → SWIFT direct ──────────────
            if src_zone == 'TELLER_ZONE' and dst_zone == 'SWIFT_ZONE':
                detected.append('SWIFT_UNAUTHORIZED')

            # ── Pre-flagged in CSV ──────────────────
            if flagged_reason and flagged_reason not in ('', 'nan'):
                if 'NRB_RULE' in flagged_reason and not detected:
                    detected.append('NRB_ZONE_VIOLATION')

            violations.append(' | '.join(detected) if detected else None)

        self.df['violation_type'] = violations
        flagged_count = self.df['violation_type'].notna().sum()
        print(f"[SWIFTAgent] NRB violations found: {flagged_count} messages")
        return self


    # ── Isolation Forest on SWIFT features ────
    def score(self):
        print("[SWIFTAgent] Running Isolation Forest on SWIFT features...")

        feature_cols = ['amount_usd', 'msg_count', 'bytes', 'duration_sec', 'hour']
        available    = [c for c in feature_cols if c in self.df.columns]
        X = self.df[available].apply(
            pd.to_numeric, errors='coerce'
        ).fillna(0)

        model = IsolationForest(
            contamination=CONTAMINATION,
            random_state=RANDOM_STATE,
        )
        self.df['anomaly_score'] = model.fit_predict(X)

        # Flag if violated rules OR Isolation Forest flagged
        self.df['is_flagged'] = (
            (self.df['anomaly_score'] == -1) |
            (self.df['violation_type'].notna())
        )

        count = self.df['is_flagged'].sum()
        print(f"[SWIFTAgent] Scoring done | Flagged: {count} messages")
        return self


    # ── Return flagged SWIFT events ────────────
    def get_flagged(self) -> pd.DataFrame:
        flagged = self.df[self.df['is_flagged']].copy()

        # Fill IF-only detections
        mask = flagged['violation_type'].isna()
        flagged.loc[mask, 'violation_type'] = 'ANOMALOUS_SWIFT'

        flagged['behavior_type'] = flagged['violation_type']
        flagged['source']        = 'SWIFTAgent'
        self.flagged             = flagged

        print(f"\n[SWIFTAgent] ── Flagged SWIFT Messages ──────────")
        display_cols = [c for c in [
            'msg_id', 'src_zone', 'dst_zone', 'msg_type',
            'amount_usd', 'hour', 'violation_type'
        ] if c in flagged.columns]
        print(flagged[display_cols].to_string(index=False))
        print(f"[SWIFTAgent] Total flagged: {len(flagged)}")
        return flagged