from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Dict, Optional


class DigestCache:
    """Content-addressed cache keyed by artifact SHA-256 digest + policy bundle hash."""

    def __init__(self, ttl_seconds: int = 3600) -> None:
        self.ttl_seconds = ttl_seconds
        self._store: Dict[str, tuple[float, Dict[str, Any]]] = {}
        self.hits = 0
        self.misses = 0

    @staticmethod
    def make_key(digests: list[str], policy_hash: str) -> str:
        payload = json.dumps({"digests": sorted(digests), "policy": policy_hash}, sort_keys=True)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        item = self._store.get(key)
        if not item:
            self.misses += 1
            return None
        expires_at, data = item
        if time.time() > expires_at:
            del self._store[key]
            self.misses += 1
            return None
        self.hits += 1
        return data

    def set(self, key: str, value: Dict[str, Any]) -> None:
        self._store[key] = (time.time() + self.ttl_seconds, value)

    def clear(self) -> None:
        self._store.clear()

    def stats(self) -> Dict[str, Any]:
        total = self.hits + self.misses
        return {
            "entries": len(self._store),
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate": round(self.hits / total, 3) if total else 0.0,
        }


digest_cache = DigestCache()
