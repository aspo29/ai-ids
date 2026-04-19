# ─────────────────────────────────────────────
# Sentinels of the Network — Correlation Agent
# Final: MITRE ATT&CK mapping + lateral movement
# ─────────────────────────────────────────────

import json
import os
import pandas as pd
from datetime import datetime
from collections import defaultdict
from config.settings import CORRELATION_REPORT_PATH


class CorrelationAgent:
    """
    Receives flagged rows from ALL agents and maps
    each alert to a MITRE ATT&CK tactic + technique.

    Detects lateral movement when multiple agents
    all report alerts in the same pipeline run —
    indicating a coordinated multi-stage attack.

    Sources accepted:
    - PacketAgent   → Initial Access / C2
    - FlowAgent     → Command and Control
    - BehaviorAgent → Privilege Escalation / Collection
    """

    def __init__(self, mitre_map_path='data/mitre_attack_map.json'):
        self.mitre_map_path    = mitre_map_path
        self.all_flagged       = []
        self.correlated        = []
        self.lateral_movement  = None      # filled by detect_lateral_movement()
        self.mitre_map         = None
        self.report_path       = CORRELATION_REPORT_PATH
        self._report_text      = ''

        self._load_mitre_map()
        print(f"[CorrelationAgent] Initialized | MITRE map: {mitre_map_path}")


    # ── Load MITRE ATT&CK map ─────────────────
    def _load_mitre_map(self):
        try:
            with open(self.mitre_map_path, 'r') as f:
                self.mitre_map = json.load(f)
            print("[CorrelationAgent] MITRE map loaded successfully")
        except FileNotFoundError:
            print(f"[CorrelationAgent] ERROR: {self.mitre_map_path} not found")
            self.mitre_map = {
                "behavior_type_map" : {},
                "source_map"        : {},
                "attack_chain_order": []
            }


    # ── Receive flagged rows from each agent ──
    def receive(self, flagged_df: pd.DataFrame, agent_name: str):
        if flagged_df.empty:
            print(f"[CorrelationAgent] No alerts from {agent_name} — skipping")
            return self

        df           = flagged_df.copy()
        df['_agent'] = agent_name
        self.all_flagged.append(df)
        print(f"[CorrelationAgent] Received {len(df)} alerts from {agent_name}")
        return self


    # ── Map all events to MITRE ATT&CK ────────
    def correlate(self):
        print("\n[CorrelationAgent] Correlating alerts to MITRE ATT&CK...")

        if not self.all_flagged:
            print("[CorrelationAgent] WARNING: No flagged data received")
            return self

        behavior_map = self.mitre_map.get('behavior_type_map', {})
        source_map   = self.mitre_map.get('source_map', {})
        seen         = {}

        for df in self.all_flagged:
            for _, row in df.iterrows():
                agent  = row.get('_agent', 'Unknown')
                b_type = row.get('behavior_type', None)

                # Match on behavior_type first then fall back to source
                if b_type and b_type in behavior_map:
                    mitre_info = behavior_map[b_type]
                elif b_type and '|' in str(b_type):
                    first_tag  = b_type.split('|')[0].strip()
                    mitre_info = behavior_map.get(
                        first_tag, source_map.get(agent, {})
                    )
                else:
                    mitre_info = source_map.get(agent, {
                        'tactic'      : 'Unknown',
                        'technique_id': 'T0000',
                        'technique'   : 'Unknown Technique',
                        'stage'       : 'Stage ? — Unknown',
                        'description' : 'No mapping found',
                        'severity'    : 'MEDIUM'
                    })

                # Deduplicate — BehaviorAgent per user / others per agent
                user      = row.get('user_id', None)
                dedup_key = (agent, mitre_info.get('stage'), user) \
                            if user else (agent, mitre_info.get('stage'))

                if dedup_key not in seen:
                    seen[dedup_key] = {
                        'agent'        : agent,
                        'user_or_flow' : user if user else agent,
                        'behavior_type': b_type or 'N/A',
                        'stage'        : mitre_info.get('stage',        'Unknown'),
                        'tactic'       : mitre_info.get('tactic',       'Unknown'),
                        'technique_id' : mitre_info.get('technique_id', 'T0000'),
                        'technique'    : mitre_info.get('technique',    'Unknown'),
                        'description'  : mitre_info.get('description',  ''),
                        'severity'     : mitre_info.get('severity',     'MEDIUM'),
                        'count'        : 1,
                    }
                else:
                    seen[dedup_key]['count'] += 1

        self.correlated = list(seen.values())
        print(f"[CorrelationAgent] Correlated {len(self.correlated)} unique events")
        return self


    # ── Step 12.2: Detect lateral movement ────
    def detect_lateral_movement(self):
        """
        Lateral movement is confirmed when ALL THREE
        agents report alerts in the same pipeline run.

        Logic:
        - PacketAgent  flagged → attacker gained initial access
        - FlowAgent    flagged → C2 channel established
        - BehaviorAgent flagged → attacker now inside moving laterally

        This combination maps to MITRE T1021 Remote Services.
        """
        print("\n[CorrelationAgent] Checking for lateral movement...")

        active_agents = set(e['agent'] for e in self.correlated)
        required      = {'PacketAgent', 'FlowAgent', 'BehaviorAgent'}

        # Step 12.3: All 3 agents flagged = coordinated attack confirmed
        if required.issubset(active_agents):
            lm_map = self.mitre_map.get(
                'behavior_type_map', {}
            ).get('LATERAL_MOVEMENT', {})

            self.lateral_movement = {
                'detected'     : True,
                'agents'       : sorted(active_agents),
                'stage'        : lm_map.get('stage',        'Stage 3 — Lateral Movement'),
                'tactic'       : lm_map.get('tactic',       'Lateral Movement'),
                'technique_id' : lm_map.get('technique_id', 'T1021'),
                'technique'    : lm_map.get('technique',    'Remote Services'),
                'description'  : lm_map.get('description',  ''),
                'severity'     : lm_map.get('severity',     'CRITICAL'),
            }
            print(
                f"[CorrelationAgent] !! LATERAL MOVEMENT DETECTED !!\n"
                f"[CorrelationAgent]    Active agents : {sorted(active_agents)}\n"
                f"[CorrelationAgent]    Technique     : T1021 Remote Services\n"
                f"[CorrelationAgent]    Severity      : CRITICAL"
            )
        else:
            self.lateral_movement = {'detected': False}
            missing = required - active_agents
            print(
                f"[CorrelationAgent] No lateral movement — "
                f"missing signals from: {missing}"
            )

        return self


    # ── Step 12.4: Print full attack chain ────
    def summarize(self):
        if not self.correlated:
            print("[CorrelationAgent] Nothing to summarize")
            return self

        timestamp   = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        chain_order = self.mitre_map.get('attack_chain_order', [])

        # Group by stage
        by_stage = defaultdict(list)
        for event in self.correlated:
            by_stage[event['stage']].append(event)

        # Sort stages by defined chain order
        sorted_stages = sorted(
            by_stage.keys(),
            key=lambda s: chain_order.index(s) if s in chain_order else 99
        )

        border = "═" * 64
        thin   = "─" * 64
        lines  = []

        lines.append(f"\n{border}")
        lines.append(f"  SENTINELS OF THE NETWORK")
        lines.append(f"  MITRE ATT&CK CORRELATION REPORT")
        lines.append(f"  Generated          : {timestamp}")
        lines.append(f"  Total unique events: {len(self.correlated)}")
        lines.append(f"{border}")

        # ── Print each stage ───────────────────
        for stage in sorted_stages:
            events = by_stage[stage]
            lines.append(f"\n  {stage}")
            lines.append(f"  {thin}")

            for e in events:
                lines.append(f"  Agent      : {e['agent']}")
                lines.append(f"  Entity     : {e['user_or_flow']}")
                lines.append(f"  Tactic     : {e['tactic']}")
                lines.append(f"  Technique  : {e['technique_id']} — {e['technique']}")
                lines.append(f"  Behavior   : {e['behavior_type']}")
                lines.append(f"  Severity   : {e['severity']}")
                lines.append(f"  Events     : {e['count']} flagged rows")
                lines.append(f"  Detail     : {e['description']}")
                lines.append(f"  {thin}")

        # ── Step 12.4: Lateral movement block ─
        if self.lateral_movement and self.lateral_movement.get('detected'):
            lm = self.lateral_movement
            lines.append(f"\n  {lm['stage']}")
            lines.append(f"  {thin}")
            lines.append(f"  !! LATERAL MOVEMENT CONFIRMED !!")
            lines.append(f"  Tactic     : {lm['tactic']}")
            lines.append(f"  Technique  : {lm['technique_id']} — {lm['technique']}")
            lines.append(f"  Signals    : {', '.join(lm['agents'])}")
            lines.append(f"  Severity   : {lm['severity']}")
            lines.append(f"  Detail     : {lm['description']}")
            lines.append(f"  {thin}")

        # ── Overall severity ───────────────────
        severities = [e['severity'] for e in self.correlated]
        if self.lateral_movement and self.lateral_movement.get('detected'):
            severities.append('CRITICAL')

        chain_severity = (
            'CRITICAL' if 'CRITICAL' in severities else
            'HIGH'     if 'HIGH'     in severities else
            'MEDIUM'
        )

        action = {
            'CRITICAL': '!! IMMEDIATE endpoint isolation and SOC escalation required !!',
            'HIGH'    : 'Investigate flagged entities and monitor lateral movement',
            'MEDIUM'  : 'Log and monitor — no immediate action required',
        }.get(chain_severity, 'Review logs')

        lines.append(f"\n{border}")
        lines.append(f"  OVERALL CHAIN SEVERITY : !! {chain_severity} !!")
        lines.append(f"  ACTION : {action}")
        lines.append(f"{border}\n")

        self._report_text = '\n'.join(lines)
        print(self._report_text)
        return self


    # ── Save full report to logs/ ─────────────
    def save(self):
        os.makedirs('logs', exist_ok=True)

        with open(self.report_path, 'a') as f:
            f.write(self._report_text or '[No report generated]')
            f.write("\n" + "═" * 64 + "\n")

        print(f"[CorrelationAgent] Report saved → {self.report_path}")

        # ── Ship to Elasticsearch ──────────────
        try:
            from elastic.shipper import ElasticShipper
            severities     = [e['severity'] for e in self.correlated]
            chain_severity = ('CRITICAL' if 'CRITICAL' in severities else
                              'HIGH'     if 'HIGH'     in severities else
                              'MEDIUM')
            ElasticShipper().ship_correlation(self.correlated, chain_severity)
        except Exception:
            pass

        return self