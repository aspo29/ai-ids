# ─────────────────────────────────────────────
# Sentinels of the Network — Elastic Client
# Manages connection to Elasticsearch
# Creates indices with correct mappings on startup
# ─────────────────────────────────────────────

from elasticsearch import Elasticsearch
from elasticsearch.exceptions import ConnectionError as ESConnectionError
from config.settings import ES_HOST
from elastic.index_mappings import MAPPINGS


class ElasticClient:
    """
    Singleton-style Elasticsearch connection manager.
    Creates all sentinels-* indices on first connect
    if they do not already exist.
    """

    def __init__(self):
        self.client = None
        self._connect()


    def _connect(self):
        print(f"[ElasticClient] Connecting to Elasticsearch at {ES_HOST}...")
        try:
            self.client = Elasticsearch(ES_HOST)
            info = self.client.info()
            print(f"[ElasticClient] Connected | version: {info['version']['number']}")
            self._create_indices()
        except ESConnectionError:
            print(
                "[ElasticClient] ERROR: Cannot reach Elasticsearch\n"
                "[ElasticClient] Make sure Docker is running: docker compose up -d\n"
                "[ElasticClient] Then wait ~60s for ES to start"
            )
            self.client = None


    def _create_indices(self):
        """Create all sentinels-* indices if they don't exist."""
        for index_name, mapping in MAPPINGS.items():
            if not self.client.indices.exists(index=index_name):
                self.client.indices.create(index=index_name, body=mapping)
                print(f"[ElasticClient] Created index: {index_name}")
            else:
                print(f"[ElasticClient] Index exists : {index_name}")


    def is_connected(self) -> bool:
        return self.client is not None


    def index(self, index: str, document: dict):
        """Ship a single document to an Elasticsearch index."""
        if not self.is_connected():
            return False
        try:
            self.client.index(index=index, document=document)
            return True
        except Exception as e:
            print(f"[ElasticClient] ERROR indexing to {index}: {e}")
            return False


    def bulk_index(self, index: str, documents: list):
        """Ship multiple documents to Elasticsearch in one call."""
        if not self.is_connected() or not documents:
            return 0

        from elasticsearch.helpers import bulk

        actions = [
            {'_index': index, '_source': doc}
            for doc in documents
        ]

        try:
            success, _ = bulk(self.client, actions)
            print(f"[ElasticClient] Bulk indexed {success}/{len(documents)} docs → {index}")
            return success
        except Exception as e:
            print(f"[ElasticClient] ERROR bulk indexing: {e}")
            return 0