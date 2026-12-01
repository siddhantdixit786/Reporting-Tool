"""Fuzzy matching of an input vulnerability name to a cached entry."""
from __future__ import annotations

from typing import List, Optional, Tuple

from rapidfuzz import fuzz, process

from .store import CacheStore, normalize_key

# Score thresholds (0-100).
CONFIDENT = 88     # >= this: treat as a confident match, no review needed
REVIEW = 70        # >= this (but < CONFIDENT): use match but flag for review


class Matcher:
    def __init__(self, store: CacheStore):
        self.store = store
        self._keys: List[str] = list(store.keys())

    def refresh(self):
        self._keys = list(self.store.keys())

    def best(self, name: str) -> Tuple[Optional[str], float]:
        """Return (cache_key, score) of the best fuzzy match, or (None, 0)."""
        key = normalize_key(name)
        if not self._keys:
            return None, 0.0
        if key in self.store.keys():
            return key, 100.0
        result = process.extractOne(
            key, self._keys, scorer=fuzz.token_sort_ratio
        )
        if result is None:
            return None, 0.0
        match_key, score, _ = result
        return match_key, float(score)
