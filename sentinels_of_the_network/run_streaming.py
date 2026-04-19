# ─────────────────────────────────────────────
# Sentinels of the Network — run_streaming.py
# Real-time streaming entry point
#
# BEFORE RUNNING:
# 1. Start Kafka: docker compose up -d
# 2. In terminal 1 run: python run_streaming.py producer
# 3. In terminal 2 run: python run_streaming.py consumer
# ─────────────────────────────────────────────

import sys
import threading
from streaming.kafka_producer  import SentinelProducer
from streaming.stream_pipeline import StreamPipeline


def run_producer():
    """
    Streams both network and behavior events
    to Kafka topics simultaneously using threads.
    """
    print("═" * 60)
    print("  SENTINELS — KAFKA PRODUCER STARTING")
    print("═" * 60)

    producer = SentinelProducer(delay=0.3)

    # Run both streams in parallel threads
    net_thread = threading.Thread(
        target=producer.stream_network_events,
        kwargs={'loop': True},
        daemon=True
    )
    beh_thread = threading.Thread(
        target=producer.stream_behavior_events,
        kwargs={'loop': True},
        daemon=True
    )

    net_thread.start()
    beh_thread.start()

    print("\n[Producer] Both streams running — press Ctrl+C to stop\n")

    try:
        net_thread.join()
        beh_thread.join()
    except KeyboardInterrupt:
        print("\n[Producer] Stopped by user")
        producer.close()


def run_consumer():
    """
    Starts the full streaming pipeline —
    Kafka consumer + Flink processor + agents.
    """
    print("═" * 60)
    print("  SENTINELS — STREAMING PIPELINE STARTING")
    print("═" * 60)

    pipeline = StreamPipeline()
    pipeline.run()


def main():
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python run_streaming.py producer   ← streams events to Kafka")
        print("  python run_streaming.py consumer   ← runs detection pipeline")
        sys.exit(1)

    mode = sys.argv[1].lower()

    if mode == 'producer':
        run_producer()
    elif mode == 'consumer':
        run_consumer()
    else:
        print(f"Unknown mode: {mode}")
        print("Use: producer or consumer")
        sys.exit(1)


if __name__ == '__main__':
    main()