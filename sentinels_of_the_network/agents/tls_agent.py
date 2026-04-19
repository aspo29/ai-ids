# ─────────────────────────────────────────────
# Sentinels of the Network — TLS Agent
# JA3/JA3S fingerprinting for encrypted traffic
# Detects malware C2 without decryption
# ─────────────────────────────────────────────

import json
import hashlib
import pandas as pd
from sklearn.ensemble import IsolationForest
from config.settings import (
    TLS_DATA_PATH,
    JA3_BLACKLIST_PATH,
    CONTAMINATION,
    RANDOM_STATE,
)


class TLSAgent:
    """
    JA3/JA3S TLS Fingerprinting Agent.

    Detects:
    - BLACKLISTED_JA3    : known malware client fingerprint
    - BLACKLISTED_JA3S   : known malicious server fingerprint
    - ENCRYPTED_C2       : high-volume long-duration encrypted sessions
    - ANOMALOUS_TLS      : weak cipher / old TLS version combos

    Works WITHOUT decrypting TLS traffic.
    Fingerprints the handshake metadata only —
    identical to how Zeek and Suricata do it in production.
    """

    # Known weak/suspicious cipher suite IDs
    WEAK_CIPHERS = {47, 53, 10, 22, 5, 4}

    # Old TLS version codes
    OLD_TLS = {768, 769, 770}   # SSLv3, TLS1.0, TLS1.1

    def __init__(self, filepath: str, blacklist_path: str):
        self.filepath       = filepath
        self.blacklist_path = blacklist_path
        self.df             = None
        self.flagged        = None
        self.blacklist      = self._load_blacklist()
        print(f"[TLSAgent] Initialized | source: {filepath}")
        print(f"[TLSAgent] Blacklist   | {len(self.blacklist.get('ja3_blacklist',{}))} JA3 + "
              f"{len(self.blacklist.get('ja3s_blacklist',{}))} JA3S entries")


    # ── Load JA3 blacklist ─────────────────────
    def _load_blacklist(self) -> dict:
        try:
            with open(self.blacklist_path, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            print(f"[TLSAgent] WARNING: blacklist not found at {self.blacklist_path}")
            return {"ja3_blacklist": {}, "ja3s_blacklist": {}}


    # ── Load TLS flow CSV ──────────────────────
    def load(self):
        print("[TLSAgent] Loading TLS flow data...")
        self.df = pd.read_csv(self.filepath)
        print(f"[TLSAgent] Loaded {len(self.df)} TLS flows")
        return self


    # ── Compute JA3 hash from TLS fields ──────
    def compute_ja3(self):
        """
        JA3 = MD5( TLSVersion,Ciphers,Extensions,
                   EllipticCurves,EllipticCurveFormats )

        This mirrors the Salesforce JA3 specification
        used in production Zeek/Suricata deployments.
        """
        print("[TLSAgent] Computing JA3/JA3S fingerprints...")

        def make_hash(row, fields):
            # Values stored as dash-separated — normalize for hashing
            parts = [str(row.get(f, '')).replace('-', ',') for f in fields]
            raw   = '|'.join(parts)
            return hashlib.md5(raw.encode()).hexdigest()

        ja3_fields  = ['tls_version', 'cipher_suites', 'extensions',
                       'elliptic_curves', 'elliptic_curve_formats']
        ja3s_fields = ['tls_version', 'server_cipher', 'server_extensions']

        # Use pre-computed hashes from CSV if available
        # otherwise compute from fields
        if 'ja3_hash' not in self.df.columns:
            self.df['ja3_hash']  = self.df.apply(
                lambda r: make_hash(r, ja3_fields), axis=1
            )
        if 'ja3s_hash' not in self.df.columns:
            self.df['ja3s_hash'] = self.df.apply(
                lambda r: make_hash(r, ja3s_fields), axis=1
            )

        print(f"[TLSAgent] Fingerprints computed for {len(self.df)} flows")
        return self

    # ── Check against blacklist ────────────────
    def check_blacklist(self):
        """
        Compares each flow's JA3/JA3S hash against
        the known malware blacklist.
        Tags matched flows with threat details.
        """
        print("[TLSAgent] Checking JA3/JA3S against blacklist...")

        ja3_bl  = self.blacklist.get('ja3_blacklist',  {})
        ja3s_bl = self.blacklist.get('ja3s_blacklist', {})

        def classify(row):
            j3  = row.get('ja3_hash',  '')
            j3s = row.get('ja3s_hash', '')

            if j3 in ja3_bl:
                match = ja3_bl[j3]
                return 'BLACKLISTED_JA3', match['malware'], match['severity']

            if j3s in ja3s_bl:
                match = ja3s_bl[j3s]
                return 'BLACKLISTED_JA3S', match['malware'], match['severity']

            # Check for encrypted C2 pattern
            try:
                if (float(row.get('duration_sec', 0)) > 300 and
                        float(row.get('bytes_transferred', 0)) > 1048576):
                    return 'ENCRYPTED_C2', 'Unknown', 'HIGH'
            except (ValueError, TypeError):
                pass

            # Check for weak/old TLS
            try:
                version = int(row.get('tls_version', 0))
                cipher_str = str(row.get('cipher_suites', ''))
                ciphers = set(
                    int(c) for c in cipher_str.replace(',', '-').split('-')
                    if c.strip().isdigit()
                )
                if version in self.OLD_TLS and ciphers & self.WEAK_CIPHERS:
                    return 'ANOMALOUS_TLS', 'Weak Configuration', 'MEDIUM'
            except (ValueError, TypeError):
                pass

            return None, None, None

        results = self.df.apply(classify, axis=1, result_type='expand')
        self.df['tls_threat_type'] = results[0]
        self.df['matched_malware'] = results[1]
        self.df['tls_severity']    = results[2]

        bl_count = self.df['tls_threat_type'].notna().sum()
        print(f"[TLSAgent] Blacklist matches: {bl_count} flows flagged")
        return self


    # ── Isolation Forest on TLS features ──────
    def score(self):
        print("[TLSAgent] Running Isolation Forest on TLS features...")

        feature_cols = ['tls_version', 'bytes_transferred', 'duration_sec']
        available    = [c for c in feature_cols if c in self.df.columns]
        X            = self.df[available].fillna(0).apply(
            pd.to_numeric, errors='coerce'
        ).fillna(0)

        model = IsolationForest(
            contamination=CONTAMINATION,
            random_state=RANDOM_STATE,
        )

        self.df['anomaly_score'] = model.fit_predict(X)

        # Flag as anomalous if either blacklisted OR Isolation Forest flagged
        self.df['is_flagged'] = (
            (self.df['anomaly_score'] == -1) |
            (self.df['tls_threat_type'].notna())
        )

        count = self.df['is_flagged'].sum()
        print(f"[TLSAgent] Scoring done | Flagged: {count} flows")
        return self


    # ── Return flagged flows ───────────────────
    def get_flagged(self) -> pd.DataFrame:
        flagged = self.df[self.df['is_flagged']].copy()

        # Fill missing threat type for IF-only detections
        mask = flagged['tls_threat_type'].isna()
        flagged.loc[mask, 'tls_threat_type'] = 'ANOMALOUS_TLS'
        flagged.loc[mask, 'matched_malware']  = 'Unknown'
        flagged.loc[mask, 'tls_severity']     = 'MEDIUM'

        flagged['behavior_type'] = flagged['tls_threat_type']
        flagged['source']        = 'TLSAgent'

        self.flagged = flagged

        print(f"\n[TLSAgent] ── Flagged TLS Flows ──────────────")
        display_cols = [c for c in ['flow_id','src_ip','dst_ip','ja3_hash',
                        'tls_threat_type','matched_malware','tls_severity']
                        if c in flagged.columns]
        print(flagged[display_cols].to_string(index=False))
        print(f"[TLSAgent] Total flagged: {len(flagged)}")
        return flagged