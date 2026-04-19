# ─────────────────────────────────────────────
# Sentinels of the Network — Alert Agent
# Step 14.4: Refactored multi-source SOC alerter
# Receives flagged rows from any agent and alerts
# ─────────────────────────────────────────────

import os
import pandas as pd
from datetime import datetime
from config.settings import ALERT_THRESHOLD, ALERT_LOG_PATH


class AlertAgent:
    """
    Evaluates flagged anomalies from all agents.
    Determines severity level (HIGH / LOW),
    prints a formatted SOC alert to terminal,
    and writes the alert to logs/alerts.log.
    """

    def __init__(self):
        self.threshold = ALERT_THRESHOLD
        self.log_path  = ALERT_LOG_PATH
        os.makedirs('logs', exist_ok=True)
        print(f"[AlertAgent] Initialized | Threshold: {self.threshold}")


    # ── Evaluate and alert ────────────────────
    def check(self, flagged: pd.DataFrame, agent_name: str = "UnknownAgent"):
        count     = len(flagged)
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        severity  = "HIGH" if count >= self.threshold else "LOW"

        # ── Format the SOC alert message ──────
        border  = "=" * 58
        message = (
            f"\n{border}\n"
            f"  [{timestamp}]  SOC ALERT\n"
            f"{border}\n"
            f"  Severity  : {severity}\n"
            f"  Source    : {agent_name}\n"
            f"  Anomalies : {count} events flagged\n"
            f"  Threshold : {self.threshold}\n"
            f"  Action    : {'!! Immediate investigation required !!' if severity == 'HIGH' else 'Monitor — no immediate action needed'}\n"
            f"{border}\n"
        )

        print(message)
        self._log_alert(message)

        # ── Ship to Elasticsearch ──────────────
        try:
            from elastic.shipper import ElasticShipper
            ElasticShipper().ship_alert(
                severity     = severity,
                agent_name   = agent_name,
                anomaly_count= count,
                action       = message,
            )
        except Exception:
            pass   # ES not running — skip silently

        return severity


    # ── Write alert to log file ───────────────
    def _log_alert(self, message: str):
        with open(self.log_path, 'a') as f:
            f.write(message + "\n")
        print(f"[AlertAgent] Alert saved → {self.log_path}")