# ─────────────────────────────────────────────
# Sentinels of the Network — Stream Pipeline
# Connects Kafka consumer to Flink processor
# This is the real-time coordination layer
# ─────────────────────────────────────────────

from streaming.kafka_consumer  import SentinelConsumer
from streaming.flink_processor import FlinkProcessor


class StreamPipeline:
    """
    Orchestrates the real-time streaming pipeline.

    Flow:
    Kafka topics → SentinelConsumer → event windows
                → FlinkProcessor   → agent scoring
                → AlertAgent       → SOC alerts
                → logs/            → persisted output
    """

    def __init__(self):
        self.consumer  = SentinelConsumer()
        self.processor = FlinkProcessor()
        print("[StreamPipeline] Initialized — ready to receive events")


    def run(self):
        print("\n[StreamPipeline] Starting real-time pipeline...")
        print("[StreamPipeline] Press Ctrl+C to stop\n")

        try:
            for window in self.consumer.consume_windows():
                self.processor.process_window(window)

        except KeyboardInterrupt:
            print("\n[StreamPipeline] Stopped by user")

        finally:
            self.consumer.close()
            self.processor.print_summary()
            print("[StreamPipeline] Pipeline shut down cleanly")