# ─────────────────────────────────────────────
# Sentinels of the Network — Kafka Producer
# Simulates live network event stream by reading
# CSV data and publishing events to Kafka topics
# one row at a time with a small delay
# ─────────────────────────────────────────────

import json
import time
import random
import pandas as pd
from kafka import KafkaProducer
from kafka.errors import NoBrokersAvailable
from datetime import datetime
from config.settings import (
    KAFKA_BROKER,
    KAFKA_TOPIC_NETWORK,
    KAFKA_TOPIC_BEHAVIOR,
    PACKET_DATA_PATH,
    BEHAVIOR_DATA_PATH,
)


class SentinelProducer:
    """
    Reads CSV data row by row and publishes each
    event to the appropriate Kafka topic.

    Topics:
    - network-events  → PacketAgent / FlowAgent data
    - behavior-events → BehaviorAgent / UEBA data

    Simulates real-time by adding a small delay
    between each published event.
    """

    def __init__(self, delay=0.3):
        self.delay    = delay     # seconds between events
        self.producer = None
        self._connect()


    # ── Connect to Kafka broker ───────────────
    def _connect(self):
        print(f"[Producer] Connecting to Kafka at {KAFKA_BROKER}...")
        try:
            self.producer = KafkaProducer(
                bootstrap_servers  = KAFKA_BROKER,
                value_serializer   = lambda v: json.dumps(v).encode('utf-8'),
                key_serializer     = lambda k: k.encode('utf-8') if k else None,
                acks               = 'all',
                retries            = 3,
            )
            print("[Producer] Connected to Kafka successfully")
        except NoBrokersAvailable:
            print(
                "[Producer] ERROR: Kafka broker not available\n"
                "[Producer] Make sure Docker is running: docker compose up -d"
            )
            raise


    # ── Inject anomalous rows randomly ────────
    def _maybe_inject_anomaly(self, row: dict) -> dict:
        """
        Randomly inject extreme values into 10% of
        events to simulate real attack traffic.
        """
        if random.random() < 0.10:
            row['bytes_transferred']  = random.randint(500000, 2000000)
            row['failed_logins']      = random.randint(15, 30)
            row['privileged_actions'] = random.randint(50, 100)
            row['db_queries']         = random.randint(800, 1500)
            row['logon_hour']         = random.choice([0, 1, 2, 3, 23])
            row['_injected']          = True
        return row


    # ── Stream network events ─────────────────
    def stream_network_events(self, loop=True):
        """
        Reads sample_traffic.csv and publishes each
        row to the network-events Kafka topic.
        Loops continuously if loop=True.
        """
        print(f"\n[Producer] Streaming network events → {KAFKA_TOPIC_NETWORK}")

        try:
            df = pd.read_csv(PACKET_DATA_PATH)
        except FileNotFoundError:
            print(f"[Producer] ERROR: {PACKET_DATA_PATH} not found")
            return

        cycle = 0
        while True:
            cycle += 1
            print(f"\n[Producer] ── Network cycle {cycle} ──────────────")

            for _, row in df.iterrows():
                event              = row.to_dict()
                event['timestamp'] = datetime.now().isoformat()
                event['source']    = 'network'
                event              = self._maybe_inject_anomaly(event)

                self.producer.send(
                    KAFKA_TOPIC_NETWORK,
                    key   = f"net-{cycle}",
                    value = event
                )
                # injected = " ← INJECTED ANOMALY" if event.get('_injected') else ""
                # print(f"[Producer] → network-events | {event['timestamp']}{injected}")

                # Only print injected anomalies — skip normal events
                if event.get('_injected'):
                    print(f"[Producer] → network-events ← INJECTED ANOMALY | {event['timestamp']}")
                time.sleep(self.delay)

            self.producer.flush()

            if not loop:
                break

            # Short pause between cycles
            time.sleep(2)


    # ── Stream behavior events ─────────────────
    def stream_behavior_events(self, loop=True):
        """
        Reads sample_behavior.csv and publishes each
        row to the behavior-events Kafka topic.
        """
        print(f"\n[Producer] Streaming behavior events → {KAFKA_TOPIC_BEHAVIOR}")

        try:
            df = pd.read_csv(BEHAVIOR_DATA_PATH)
        except FileNotFoundError:
            print(f"[Producer] ERROR: {BEHAVIOR_DATA_PATH} not found")
            return

        cycle = 0
        while True:
            cycle += 1
            print(f"\n[Producer] ── Behavior cycle {cycle} ─────────────")

            for _, row in df.iterrows():
                event              = row.to_dict()
                event['timestamp'] = datetime.now().isoformat()
                event['source']    = 'behavior'
                event              = self._maybe_inject_anomaly(event)

                self.producer.send(
                    KAFKA_TOPIC_BEHAVIOR,
                    key   = f"beh-{cycle}",
                    value = event
                )

                # print(f"[Producer] → behavior-events | user: {event.get('user_id','?')} | {event['timestamp']}")
                # Only print every 5th user to reduce noise
                uid = event.get('user_id', '?')
                if uid.endswith(('5', '0')):
                    print(f"[Producer] → behavior-events | user: {uid} | {event['timestamp']}")
                time.sleep(self.delay)

            self.producer.flush()

            if not loop:
                break

            time.sleep(2)


    def close(self):
        if self.producer:
            self.producer.close()
            print("[Producer] Kafka producer closed")