# ─────────────────────────────────────────────
# Sentinels of the Network — Flink Processor
# Windowed stream processing engine
# Receives event windows from Kafka consumer
# and scores them through the agent pipeline
# ─────────────────────────────────────────────

import time
import pandas as pd
from io import StringIO
from datetime import datetime
from sklearn.ensemble import IsolationForest

from agents.behavior_agent   import BehaviorAgent
from agents.alert_agent      import AlertAgent
from agents.correlation_agent import CorrelationAgent
from config.settings import (
    STREAM_WINDOW_SECONDS,
    STREAM_ANOMALY_THRESHOLD,
    STREAM_LOG_PATH,
)
import os


class FlinkProcessor:
    """
    Simulates Apache Flink windowed stream processing.

    Each window:
    1. Receives a batch of events from Kafka consumer
    2. Converts them to DataFrames
    3. Scores them through Isolation Forest
    4. Feeds flagged rows to CorrelationAgent
    5. Fires SOC alert if anomalies found
    6. Logs results to logs/stream_events.log

    Window size is controlled by STREAM_BATCH_SIZE
    and STREAM_WINDOW_SECONDS in settings.py
    """

    def __init__(self):
        self.window_count  = 0
        self.total_flagged = 0
        self.alert_agent   = AlertAgent()
        os.makedirs('logs', exist_ok=True)
        print(f"[FlinkProcessor] Initialized | window: {STREAM_WINDOW_SECONDS}s")


    # ── Score a DataFrame with Isolation Forest ─
    def _score_dataframe(self, df: pd.DataFrame, label: str) -> pd.DataFrame:
        if df.empty:
            return df

        numeric_cols = df.select_dtypes(include='number').columns.tolist()
        if not numeric_cols:
            return df

        X = df[numeric_cols].fillna(0)

        model = IsolationForest(
            contamination=STREAM_ANOMALY_THRESHOLD,
            random_state=42
        )

        df               = df.copy()
        df['anomaly_score'] = model.fit_predict(X)

        flagged_count = len(df[df['anomaly_score'] == -1])
        print(f"[FlinkProcessor] {label} scored | flagged: {flagged_count}/{len(df)}")
        return df


    # ── Tag behavior type on flagged rows ──────
    def _tag_behavior(self, df: pd.DataFrame) -> pd.DataFrame:
        if df.empty or 'anomaly_score' not in df.columns:
            return df

        def classify(row):
            tags = []
            if row.get('failed_logins', 0)      > 5:   tags.append('CREDENTIAL_ABUSE')
            if row.get('privileged_actions', 0)  > 10:  tags.append('PRIVILEGE_MISUSE')
            h = row.get('logon_hour', 12)
            if (h < 6 or h > 22) and row.get('db_queries', 0) > 100:
                tags.append('INSIDER_THREAT')
            return ' | '.join(tags) if tags else 'ANOMALOUS_BEHAVIOR'

        flagged = df[df['anomaly_score'] == -1].copy()
        if not flagged.empty:
            flagged['behavior_type'] = flagged.apply(classify, axis=1)
        return flagged


    # ── Process one window of events ──────────
    def process_window(self, window: dict):
        """
        Main Flink processing function.
        Called once per event window from stream_pipeline.
        """
        self.window_count += 1
        timestamp          = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        print(f"\n{'═'*60}")
        print(f"  [FLINK] WINDOW {self.window_count} | {timestamp}")
        print(f"  Network events : {len(window['network_events'])}")
        print(f"  Behavior events: {len(window['behavior_events'])}")
        print(f"{'═'*60}")

        # Simulate Flink window processing delay
        time.sleep(STREAM_WINDOW_SECONDS)

        # ── Convert to DataFrames ──────────────
        net_df = pd.DataFrame(window['network_events'])  \
                 if window['network_events']  else pd.DataFrame()
        beh_df = pd.DataFrame(window['behavior_events']) \
                 if window['behavior_events'] else pd.DataFrame()

        # ── Score through Isolation Forest ─────
        net_scored = self._score_dataframe(net_df, 'NetworkEvents')
        beh_scored = self._score_dataframe(beh_df, 'BehaviorEvents')

        # ── Get flagged rows ───────────────────
        net_flagged = net_scored[net_scored['anomaly_score'] == -1].copy() \
                      if not net_scored.empty and 'anomaly_score' in net_scored.columns \
                      else pd.DataFrame()
        beh_flagged = self._tag_behavior(beh_scored)

        # Tag sources
        if not net_flagged.empty:
            net_flagged['source'] = 'FlowAgent'
        if not beh_flagged.empty:
            beh_flagged['source'] = 'BehaviorAgent'

        window_total = len(net_flagged) + len(beh_flagged)
        self.total_flagged += window_total

        print(f"\n[FlinkProcessor] Window {self.window_count} results:")
        print(f"  Network flagged  : {len(net_flagged)}")
        print(f"  Behavior flagged : {len(beh_flagged)}")
        print(f"  Window total     : {window_total}")

        # ── Run Correlation + Alert ────────────
        if window_total > 0:
            self._run_correlation(net_flagged, beh_flagged)
            self.alert_agent.check(
                pd.concat([net_flagged, beh_flagged], ignore_index=True),
                agent_name=f"FlinkWindow-{self.window_count}"
            )
        else:
            print(f"[FlinkProcessor] Window {self.window_count} — no anomalies detected")

        # ── Log window summary ─────────────────
        self._log_window(timestamp, window_total, net_flagged, beh_flagged)

    # ── Correlate flagged events + auto-respond ───────────────
    def _run_correlation(self, net_flagged, beh_flagged):
        from agents.response_agent import ResponseAgent

        corr = CorrelationAgent(mitre_map_path='data/mitre_attack_map.json')
        (
            corr
            .receive(net_flagged, agent_name='FlowAgent')
            .receive(beh_flagged, agent_name='BehaviorAgent')
            .correlate()
            .detect_lateral_movement()
            .summarize()
            .save()
        )

        # ── AUTO RESPONSE ──────────────────────
        if corr.correlated:
            severities     = [e['severity'] for e in corr.correlated]
            chain_severity = ('CRITICAL' if 'CRITICAL' in severities else
                              'HIGH'     if 'HIGH'     in severities else
                              'MEDIUM')

            response_agent = ResponseAgent()
            response_agent.respond(corr.correlated, chain_severity)

    # ── Log window to stream_events.log ───────
    def _log_window(self, timestamp, total, net_flagged, beh_flagged):
        with open(STREAM_LOG_PATH, 'a') as f:
            f.write(
                f"[{timestamp}] Window {self.window_count} | "
                f"total_flagged={total} | "
                f"network={len(net_flagged)} | "
                f"behavior={len(beh_flagged)}\n"
            )


    # ── Print session summary ──────────────────
    def print_summary(self):
        print(f"\n{'═'*60}")
        print(f"  FLINK SESSION SUMMARY")
        print(f"  Windows processed : {self.window_count}")
        print(f"  Total flagged     : {self.total_flagged}")
        print(f"  Stream log        : {STREAM_LOG_PATH}")
        print(f"{'═'*60}\n")