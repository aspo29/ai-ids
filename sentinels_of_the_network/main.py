# ─────────────────────────────────────────────
# Sentinels of the Network — main.py
# Full pipeline — all 4 agents + MITRE correlation
# ─────────────────────────────────────────────

import os
import pandas as pd
from agents import PacketAgent, FlowAgent, AlertAgent, BehaviorAgent, CorrelationAgent, ResponseAgent, TLSAgent, SWIFTAgent,ZeekAgent, SuricataAgent, SyslogAgent, ATMAgent, CoreBankingAgent
from config.settings import (
    PACKET_DATA_PATH,
    FLOW_DATA_PATH,
    BEHAVIOR_DATA_PATH,
    ANOMALY_LOG_PATH,
    TLS_DATA_PATH, JA3_BLACKLIST_PATH,
    SWIFT_DATA_PATH, SWIFT_SEGMENTS_PATH,   
    ZEEK_LOG_PATH, SURICATA_LOG_PATH, SYSLOG_PATH,
    ATM_DATA_PATH, CORE_BANKING_PATH,
)

def _ship(flagged, method_name, *args):
    try:
        from elastic.shipper import ElasticShipper
        s = ElasticShipper()
        getattr(s, method_name)(flagged, *args)
    except Exception as e:
        print(f"[Main] ES ship warning ({method_name}): {e}")

# ── Agent runners ──────────────────────────────

def run_packet_agent(alert_agent):
    print("\n── PACKET AGENT ──────────────────────────────")
    agent   = PacketAgent(filepath=PACKET_DATA_PATH)
    flagged = agent.load().clean().score().get_flagged()
    alert_agent.check(flagged, agent_name="PacketAgent")
    _ship(flagged, 'ship_anomalies', 'PacketAgent')
    return flagged

def run_flow_agent(alert_agent):
    print("\n── FLOW AGENT ────────────────────────────────")
    agent   = FlowAgent(filepath=FLOW_DATA_PATH)
    flagged = agent.load().clean().score().get_flagged()
    alert_agent.check(flagged, agent_name="FlowAgent")
    _ship(flagged, 'ship_anomalies', 'FlowAgent')
    return flagged


def run_behavior_agent(alert_agent):
    print("\n── BEHAVIOR AGENT ────────────────────────────")
    agent   = BehaviorAgent(filepath=BEHAVIOR_DATA_PATH)
    flagged = (agent.load().clean().engineer_features()
               .score().tag_behavior().get_flagged())
    alert_agent.check(flagged, agent_name="BehaviorAgent")
    _ship(flagged, 'ship_behavior')
    return flagged


def run_tls_agent(alert_agent):
    print("\n── TLS AGENT (JA3/JA3S) ──────────────────────")
    agent   = TLSAgent(filepath=TLS_DATA_PATH,
                       blacklist_path=JA3_BLACKLIST_PATH)
    flagged = (agent.load().compute_ja3()
               .check_blacklist().score().get_flagged())
    alert_agent.check(flagged, agent_name="TLSAgent")
    _ship(flagged, 'ship_tls')
    return flagged


def run_swift_agent(alert_agent):
    print("\n── SWIFT AGENT (NRB Compliance) ──────────────")
    agent   = SWIFTAgent(filepath=SWIFT_DATA_PATH,
                         segments_path=SWIFT_SEGMENTS_PATH)
    flagged = agent.load().detect_violations().score().get_flagged()
    alert_agent.check(flagged, agent_name="SWIFTAgent")
    _ship(flagged, 'ship_swift')
    return flagged


def run_zeek_agent(alert_agent):
    print("\n── ZEEK AGENT ────────────────────────────────")
    agent   = ZeekAgent(filepath=ZEEK_LOG_PATH)
    flagged = agent.load().detect_alerts().score().get_flagged()
    alert_agent.check(flagged, agent_name="ZeekAgent")
    _ship(flagged, 'ship_generic', 'ZeekAgent', 'sentinels-zeek')
    return flagged


def run_suricata_agent(alert_agent):
    print("\n── SURICATA AGENT ────────────────────────────")
    agent   = SuricataAgent(filepath=SURICATA_LOG_PATH)
    flagged = agent.load().classify_alerts().score().get_flagged()
    alert_agent.check(flagged, agent_name="SuricataAgent")
    _ship(flagged, 'ship_generic', 'SuricataAgent', 'sentinels-suricata')
    return flagged


def run_syslog_agent(alert_agent):
    print("\n── SYSLOG AGENT ──────────────────────────────")
    agent   = SyslogAgent(filepath=SYSLOG_PATH)
    flagged = agent.load().classify_events().score().get_flagged()
    alert_agent.check(flagged, agent_name="SyslogAgent")
    _ship(flagged, 'ship_generic', 'SyslogAgent', 'sentinels-syslog')
    return flagged


def run_atm_agent(alert_agent):
    print("\n── ATM AGENT ─────────────────────────────────")
    agent   = ATMAgent(filepath=ATM_DATA_PATH)
    flagged = agent.load().detect_fraud().score().get_flagged()
    alert_agent.check(flagged, agent_name="ATMAgent")
    _ship(flagged, 'ship_generic', 'ATMAgent', 'sentinels-atm')
    return flagged


def run_core_banking_agent(alert_agent):
    print("\n── CORE BANKING AGENT (Pumori CBS) ───────────")
    agent   = CoreBankingAgent(filepath=CORE_BANKING_PATH)
    flagged = agent.load().detect_violations().score().get_flagged()
    alert_agent.check(flagged, agent_name="CoreBankingAgent")
    _ship(flagged, 'ship_generic', 'CoreBankingAgent', 'sentinels-cbs')
    return flagged


def save_all_anomalies(*dfs):
    print("\n── SAVING ALL ANOMALIES ──────────────────────")
    combined = pd.concat(list(dfs), ignore_index=True)
    os.makedirs('logs', exist_ok=True)
    combined.to_csv(ANOMALY_LOG_PATH, index=False)
    print(f"[Main] All anomalies saved → {ANOMALY_LOG_PATH}")
    return combined

# ── Entry point ────────────────────────────────

def main():
    print("═" * 62)
    print("    SENTINELS OF THE NETWORK — FULL PIPELINE STARTING")
    print("═" * 62)

    # Shared alert agent across all agents
    alert_agent = AlertAgent()

    # Run all detection agents
    packet_f   = run_packet_agent(alert_agent)
    flow_f     = run_flow_agent(alert_agent)
    behavior_f = run_behavior_agent(alert_agent)
    tls_f      = run_tls_agent(alert_agent)
    swift_f    = run_swift_agent(alert_agent)
    zeek_f     = run_zeek_agent(alert_agent)
    suricata_f = run_suricata_agent(alert_agent)
    syslog_f   = run_syslog_agent(alert_agent)
    atm_f      = run_atm_agent(alert_agent)
    cbs_f      = run_core_banking_agent(alert_agent)

    # Correlate all signals to MITRE ATT&CK
    # run_correlation_agent(packet_flagged, flow_flagged, behavior_flagged)
    print("\n── CORRELATION AGENT ─────────────────────────")
    corr = CorrelationAgent(mitre_map_path='data/mitre_attack_map.json')
    (corr
     .receive(packet_f,   "PacketAgent")
     .receive(flow_f,     "FlowAgent")
     .receive(behavior_f, "BehaviorAgent")
     .receive(tls_f,      "TLSAgent")
     .receive(swift_f,    "SWIFTAgent")
     .receive(zeek_f,     "ZeekAgent")
     .receive(suricata_f, "SuricataAgent")
     .receive(syslog_f,   "SyslogAgent")
     .receive(atm_f,      "ATMAgent")
     .receive(cbs_f,      "CoreBankingAgent")
     .correlate()
     .detect_lateral_movement()
     .summarize()
     .save())

    try:
        from elastic.shipper import ElasticShipper
        sevs = [e['severity'] for e in corr.correlated]
        chain_sev = ('CRITICAL' if 'CRITICAL' in sevs else
                     'HIGH'     if 'HIGH'     in sevs else 'MEDIUM')
        ElasticShipper().ship_correlation(corr.correlated, chain_sev)
    except Exception:
        pass

    # ── Auto response ──────────────────────────
    if corr.correlated:
        sevs      = [e['severity'] for e in corr.correlated]
        chain_sev = ('CRITICAL' if 'CRITICAL' in sevs else
                     'HIGH'     if 'HIGH'     in sevs else 'MEDIUM')
        resp = ResponseAgent()
        resp.respond(corr.correlated, chain_sev)
        resp.print_summary()

    # ── Save all anomalies ─────────────────────
    combined = save_all_anomalies(
        packet_f, flow_f, behavior_f, tls_f,
        swift_f, zeek_f, suricata_f, syslog_f,
        atm_f, cbs_f,
    )

    try:
        from elastic.shipper import ElasticShipper
        ElasticShipper().ship_stream_window(
            window_number=0,
            net_events=len(packet_f),
            beh_events=len(behavior_f),
            net_flagged=len(packet_f),
            beh_flagged=len(behavior_f),
            chain_severity='CRITICAL' if len(combined) > 0 else 'LOW',
        )
    except Exception:
        pass

    print("\n" + "═" * 62)
    print(f"  PIPELINE COMPLETE")
    print(f"  Agents run       : 10 detection + 3 support")
    print(f"  Total anomalies  : {len(combined)}")
    print(f"  Anomaly log      : {ANOMALY_LOG_PATH}")
    print(f"  Logs              : logs/")
    print(f"  ES indices active : 13 sentinels-* indices")
    print(f"  Dashboard         : http://localhost:5601/app/dashboards#/view/sentinels-soc-dashboard")
    print("═" * 62 + "\n")

if __name__ == '__main__':
    main()