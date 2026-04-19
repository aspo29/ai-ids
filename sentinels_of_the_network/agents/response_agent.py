# ─────────────────────────────────────────────
# Sentinels of the Network — Response Agent
# Auto endpoint isolation via simulated ACL rules
# Fires when severity reaches HIGH or CRITICAL
# ─────────────────────────────────────────────

import os
import random
from datetime import datetime
from config.settings import (
    RESPONSE_LOG_PATH,
    AUTO_ISOLATE_THRESHOLD,
    BLOCKED_IPS_PATH,
)


class ResponseAgent:
    """
    Automated Incident Response Agent.

    When AlertAgent fires HIGH or CRITICAL severity,
    ResponseAgent:
    1. Identifies the flagged entity (user / IP)
    2. Generates a simulated ACL block rule
    3. Adds the entity to the blocklist
    4. Logs every action with timestamp
    5. Notifies SOC of isolation action taken

    In a real deployment these ACL rules would be
    pushed to a firewall, switch, or NAC system via API.
    """

    SEVERITY_ORDER = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']

    def __init__(self):
        os.makedirs('logs', exist_ok=True)
        self.blocked_entities = set()
        self.actions_taken    = []
        self.threshold        = AUTO_ISOLATE_THRESHOLD
        self._load_existing_blocks()
        print(f"[ResponseAgent] Initialized | auto-isolate threshold: {self.threshold}")


    # ── Load already-blocked entities ─────────
    def _load_existing_blocks(self):
        if os.path.exists(BLOCKED_IPS_PATH):
            with open(BLOCKED_IPS_PATH, 'r') as f:
                for line in f:
                    entity = line.strip()
                    if entity:
                        self.blocked_entities.add(entity)
            print(f"[ResponseAgent] Loaded {len(self.blocked_entities)} existing blocks")


    # ── Decide if isolation is needed ─────────
    def evaluate(self, severity: str, correlated_events: list) -> bool:
        """
        Returns True if auto-isolation should fire.
        Triggers on HIGH or CRITICAL severity.
        """
        sev_index       = self.SEVERITY_ORDER.index(severity) \
                          if severity in self.SEVERITY_ORDER else 0
        thresh_index    = self.SEVERITY_ORDER.index(self.threshold) \
                          if self.threshold in self.SEVERITY_ORDER else 2

        should_isolate  = sev_index >= thresh_index
        print(f"[ResponseAgent] Evaluate — severity: {severity} | isolate: {should_isolate}")
        return should_isolate


    # ── Simulate a random internal IP ─────────
    def _generate_ip(self, entity: str) -> str:
        """
        In real deployment this would resolve the
        entity to its actual IP via CMDB or DNS.
        Here we generate a consistent fake internal IP.
        """
        seed = sum(ord(c) for c in entity)
        random.seed(seed)
        return f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"


    # ── Generate ACL block rule ────────────────
    def generate_acl_rules(self, entity: str, ip: str) -> str:
        """
        Formats an ACL deny rule the way a real
        Cisco / Palo Alto firewall rule would look.
        """
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        rules = (
            f"\n  ! ── AUTO-GENERATED ACL RULE [{timestamp}] ──────────────\n"
            f"  ! Entity    : {entity}\n"
            f"  ! IP        : {ip}\n"
            f"  ! Reason    : IDS auto-isolation — anomaly detected\n"
            f"  !\n"
            f"  ip access-list extended SENTINELS_BLOCK\n"
            f"   deny ip host {ip} any log\n"
            f"   deny ip any host {ip} log\n"
            f"  interface GigabitEthernet0/0\n"
            f"   ip access-group SENTINELS_BLOCK in\n"
            f"  ! ──────────────────────────────────────────────────────────\n"
        )
        return rules


    # ── Isolate a flagged endpoint ─────────────
    def isolate_endpoint(self, entity: str, severity: str, tactic: str):
        """
        Main isolation action for a single entity.
        Generates ACL rule, blocks entity, logs action.
        """
        if entity in self.blocked_entities:
            print(f"[ResponseAgent] {entity} already isolated — skipping")
            return

        ip       = self._generate_ip(entity)
        acl_rule = self.generate_acl_rules(entity, ip)
        timestamp= datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Print isolation notice to terminal
        border = "!" * 62
        print(f"\n{border}")
        print(f"  [ResponseAgent] !! ENDPOINT ISOLATION TRIGGERED !!")
        print(f"  Time      : {timestamp}")
        print(f"  Entity    : {entity}")
        print(f"  IP        : {ip}")
        print(f"  Severity  : {severity}")
        print(f"  Tactic    : {tactic}")
        print(f"  Action    : ACL DENY rule generated and applied")
        print(acl_rule)
        print(f"{border}\n")

        # Track blocked entity
        self.blocked_entities.add(entity)
        self.actions_taken.append({
            'timestamp': timestamp,
            'entity'   : entity,
            'ip'       : ip,
            'severity' : severity,
            'tactic'   : tactic,
            'action'   : 'ISOLATED',
            'acl_rule' : acl_rule,
        })

        # Persist to blocklist
        self._append_blocklist(entity)
        # Save full action log
        self._save_action(timestamp, entity, ip, severity, tactic, acl_rule)

        # ── Ship to Elasticsearch ──────────────
        try:
            from elastic.shipper import ElasticShipper
            ElasticShipper().ship_response({
                'entity'  : entity,
                'ip'      : ip,
                'severity': severity,
                'tactic'  : tactic,
                'action'  : 'ISOLATED',
                'acl_rule': acl_rule,
            })
        except Exception:
            pass


    # ── Process all correlated events ─────────
    def respond(self, correlated_events: list, severity: str):
        """
        Main entry point — receives correlated events
        from CorrelationAgent and isolates flagged entities
        if severity meets the threshold.
        """
        if not self.evaluate(severity, correlated_events):
            print(f"[ResponseAgent] Severity {severity} below threshold — no action")
            return self

        print(f"\n[ResponseAgent] Processing {len(correlated_events)} events for response...")

        for event in correlated_events:
            entity = event.get('user_or_flow', 'unknown')
            tactic = event.get('tactic',       'Unknown')
            sev    = event.get('severity',      severity)

             # Skip generic agent names — only isolate real entities
            if entity in ('FlowAgent', 'PacketAgent', 'BehaviorAgent', 'unknown'):
                # For network agents without a user — block the simulated IP
                entity = f"net-endpoint-{event.get('agent','unknown')}"

            # ── Always ship to ES even if already blocked ──
            try:
                from elastic.shipper import ElasticShipper
                ElasticShipper().ship_response({
                    'entity'  : entity,
                    'ip'      : self._generate_ip(entity),
                    'severity': sev,
                    'tactic'  : tactic,
                    'action'  : 'ALREADY_BLOCKED' if entity in self.blocked_entities else 'ISOLATED',
                    'acl_rule': self.generate_acl_rules(entity, self._generate_ip(entity)),
                })
            except Exception:
                pass

            if entity in self.blocked_entities:
                print(f"[ResponseAgent] {entity} already isolated — skipping")
                continue

            self.isolate_endpoint(entity, sev, tactic)

        print(f"[ResponseAgent] Response complete — {len(self.actions_taken)} entities isolated")
        return self
    
    # ── Append entity to blocklist file ───────
    def _append_blocklist(self, entity: str):
        with open(BLOCKED_IPS_PATH, 'a') as f:
            f.write(entity + '\n')


    # ── Save detailed action log ───────────────
    def _save_action(self, timestamp, entity, ip, severity, tactic, acl_rule):
        with open(RESPONSE_LOG_PATH, 'a') as f:
            f.write(
                f"[{timestamp}] ISOLATION ACTION\n"
                f"  Entity   : {entity}\n"
                f"  IP       : {ip}\n"
                f"  Severity : {severity}\n"
                f"  Tactic   : {tactic}\n"
                f"  ACL Rule : {acl_rule}\n"
                f"{'─'*62}\n"
            )
        print(f"[ResponseAgent] Action logged → {RESPONSE_LOG_PATH}")


    # ── Print session summary ──────────────────
    def print_summary(self):
        print(f"\n{'═'*62}")
        print(f"  RESPONSE AGENT SUMMARY")
        print(f"  Total isolations this session : {len(self.actions_taken)}")
        print(f"  Total blocked entities        : {len(self.blocked_entities)}")
        print(f"  Blocklist                     : {BLOCKED_IPS_PATH}")
        print(f"  Response log                  : {RESPONSE_LOG_PATH}")
        print(f"{'═'*62}\n")