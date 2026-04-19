# ─────────────────────────────────────────────
# Basic Packet Capture Script using Scapy
# ─────────────────────────────────────────────

from scapy.all import sniff, IP, TCP, UDP
from datetime import datetime


def process_packet(packet):
    """Callback function for each captured packet"""

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Default values
    src_ip = "Unknown"
    dst_ip = "Unknown"
    proto = "Other"

    # Extract IP layer
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        # Detect protocol
        if packet.haslayer(TCP):
            proto = "TCP"
        elif packet.haslayer(UDP):
            proto = "UDP"
        else:
            proto = "IP"

    # Print summary
    print(f"[{timestamp}] {proto} | {src_ip} → {dst_ip}")


def start_sniffing():
    print("=" * 60)
    print(" LIVE PACKET CAPTURE STARTED (Press CTRL+C to stop)")
    print("=" * 60)

    sniff(
        prn=process_packet,   # function called per packet
        store=False,          # do not store packets in memory
    )


if __name__ == "__main__":
    start_sniffing()