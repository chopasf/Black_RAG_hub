"""Hybrid retrieval with policy filters on both Qdrant branches."""

import os
from itertools import batched
from functools import cached_property, lru_cache

from qdrant_client import QdrantClient, models

COLLECTION = "rag_chunks"


class SearchIndex:
    def __init__(self):
        self.client = QdrantClient(url=os.getenv("QDRANT_URL", "http://localhost:6333"), timeout=15)

    @cached_property
    def encoder(self):
        from sentence_transformers import SentenceTransformer

        return SentenceTransformer("intfloat/multilingual-e5-small")

    @cached_property
    def reranker(self):
        from sentence_transformers import CrossEncoder

        return CrossEncoder("BAAI/bge-reranker-v2-m3")

    def initialize(self):
        if not self.client.collection_exists(COLLECTION):
            self.client.create_collection(
                COLLECTION, vectors_config={"dense": models.VectorParams(size=384, distance=models.Distance.COSINE)}
            )
        self.client.create_payload_index(COLLECTION, "version_id", models.PayloadSchemaType.KEYWORD, wait=True)
        self.client.create_payload_index(
            COLLECTION, "text", models.TextIndexParams(type="text", scoring=True), wait=True
        )

    def put(self, rows):
        vectors = self.encoder.encode(["passage: " + row["text"] for row in rows], normalize_embeddings=True)
        self.client.upsert(COLLECTION, [
            models.PointStruct(id=row["id"], vector={"dense": vector.tolist()}, payload=dict(row))
            for row, vector in zip(rows, vectors, strict=True)
        ], wait=True)

    def restore(self, rows):
        for batch in batched(rows, 256):
            present = self.client.retrieve(
                COLLECTION, [row["id"] for row in batch], with_payload=False, with_vectors=False,
            )
            existing = {str(point.id) for point in present}
            missing = [row for row in batch if row["id"] not in existing]
            if missing:
                self.put(missing)

    def remove_versions(self, version_ids):
        if version_ids:
            self.client.delete(
                COLLECTION,
                points_selector=models.Filter(must=[
                    models.FieldCondition(key="version_id", match=models.MatchAny(any=version_ids)),
                ]),
                wait=True,
            )

    def candidates(self, query, allowed):
        if not allowed:
            return []
        policy = models.Filter(must=[
            models.FieldCondition(key="version_id", match=models.MatchAny(any=sorted(allowed)))
        ])
        vector = self.encoder.encode("query: " + query, normalize_embeddings=True).tolist()
        result = self.client.query_points(
            COLLECTION,
            prefetch=[
                models.Prefetch(query=models.TextQuery(text=query), using="text", filter=policy, limit=24),
                models.Prefetch(query=vector, using="dense", filter=policy, limit=24),
            ],
            query=models.FusionQuery(fusion=models.Fusion.RRF),
            query_filter=policy, limit=12, with_payload=False,
        )
        return [(str(point.id), point.score) for point in result.points]

    def rank(self, query, rows):
        if not rows:
            return []
        scores = self.reranker.predict([(query, row["text"]) for row in rows])
        return sorted(
            ((float(score), row) for score, row in zip(scores, rows, strict=True)),
            key=lambda item: item[0], reverse=True,
        )


@lru_cache
def index():
    return SearchIndex()
