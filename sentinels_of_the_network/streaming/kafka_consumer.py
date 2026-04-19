# ─────────────────────────────────────────────
# Sentinels of the Network — Kafka Consumer
# Reads events from Kafka topics and batches
# them into windows for Flink processing
# ─────────────────────────────────────────────

import json
from kafka import KafkaConsumer
from kafka.errors import NoBrokersAvailable
from config.settings import (
    KAFKA_BROKER,
    KAFKA_TOPIC_NETWORK,
    KAFKA_TOPIC_BEHAVIOR,
    KAFKA_CONSUMER_GROUP,
    STREAM_BATCH_SIZE,
)


class SentinelConsumer:
    """
    Consumes events from Kafka topics.
    Batches events into windows of STREAM_BATCH_SIZE
    rows and yields them for Flink processing.

    Subscribes to:
    - network-events  → network traffic
    - behavior-events → user behavior
    """

    def __init__(self):
        self.consumer = None
        self._connect()


    # ── Connect to Kafka broker ───────────────
    def _connect(self):
        print(f"[Consumer] Connecting to Kafka at {KAFKA_BROKER}...")
        try:
            self.consumer = KafkaConsumer(
                KAFKA_TOPIC_NETWORK,
                KAFKA_TOPIC_BEHAVIOR,
                bootstrap_servers    = KAFKA_BROKER,
                group_id             = KAFKA_CONSUMER_GROUP,
                value_deserializer   = lambda v: json.loads(v.decode('utf-8')),
                auto_offset_reset    = 'latest',
                enable_auto_commit   = True,
                consumer_timeout_ms  = 10000,   # stop waiting after 10s of silence
            )
            print("[Consumer] Connected — subscribed to topics:")
            print(f"           → {KAFKA_TOPIC_NETWORK}")
            print(f"           → {KAFKA_TOPIC_BEHAVIOR}")
        except NoBrokersAvailable:
            print(
                "[Consumer] ERROR: Kafka broker not available\n"
                "[Consumer] Make sure Docker is running: docker compose up -d"
            )
            raise


    # ── Consume and yield event windows ───────
    def consume_windows(self):
        """
        Generator — reads Kafka messages and yields
        batches (windows) of events for processing.

        Yields:
            dict with keys:
            - network_events  : list of network event dicts
            - behavior_events : list of behavior event dicts
            - window_size     : total events in this window
        """
        # print(f"\n[Consumer] Waiting for events (batch size: {STREAM_BATCH_SIZE})...")

        # network_batch  = []
        # behavior_batch = []

        # for message in self.consumer:
        #     event = message.value
        #     topic = message.topic

        #     if topic == KAFKA_TOPIC_NETWORK:
        #         network_batch.append(event)
        #         print(f"[Consumer] ← network-events  | buffered: {len(network_batch)}")
        #     elif topic == KAFKA_TOPIC_BEHAVIOR:
        #         behavior_batch.append(event)
        #         print(f"[Consumer] ← behavior-events | buffered: {len(behavior_batch)}")

        #     # Yield window when batch is full
        #     total = len(network_batch) + len(behavior_batch)
        #     if total >= STREAM_BATCH_SIZE:
        #         print(f"\n[Consumer] Window ready — {total} events → sending to Flink")

        #         yield {
        #             'network_events' : network_batch.copy(),
        #             'behavior_events': behavior_batch.copy(),
        #             'window_size'    : total,
        #         }

        #         # Reset batches for next window
        #         network_batch  = []
        #         behavior_batch = []

        # # Yield any remaining events when consumer times out
        # total = len(network_batch) + len(behavior_batch)
        # if total > 0:
        #     print(f"\n[Consumer] Final window — {total} remaining events")
        #     yield {
        #         'network_events' : network_batch,
        #         'behavior_events': behavior_batch,
        #         'window_size'    : total,
        #     }

        print(f"\n[Consumer] Waiting for events (batch size: {STREAM_BATCH_SIZE})...")

        network_batch  = []
        behavior_batch = []

        for message in self.consumer:
            event = message.value
            topic = message.topic

            if topic == KAFKA_TOPIC_NETWORK:
                network_batch.append(event)
            elif topic == KAFKA_TOPIC_BEHAVIOR:
                behavior_batch.append(event)

            total = len(network_batch) + len(behavior_batch)

            # Only print every 5 events so terminal stays clean
            if total % 5 == 0:
                print(f"[Consumer] Buffering — net:{len(network_batch)} beh:{len(behavior_batch)} / {STREAM_BATCH_SIZE}")

            if total >= STREAM_BATCH_SIZE:
                print(f"[Consumer] Window ready — {total} events → Flink")
                yield {
                    'network_events' : network_batch.copy(),
                    'behavior_events': behavior_batch.copy(),
                    'window_size'    : total,
                }
                network_batch  = []
                behavior_batch = []

        total = len(network_batch) + len(behavior_batch)
        if total > 0:
            print(f"\n[Consumer] Final window — {total} remaining events")
            yield {
                'network_events' : network_batch,
                'behavior_events': behavior_batch,
                'window_size'    : total,
            }

    def close(self):
        if self.consumer:
            self.consumer.close()
            print("[Consumer] Kafka consumer closed")