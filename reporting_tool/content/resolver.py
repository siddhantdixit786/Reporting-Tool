"""Resolve a vulnerability name into a fully-populated Finding.

Resolution order:
  1. Exact cache hit          -> use it (source=cache, no review)
  2. Confident fuzzy match    -> use cached entry (source=cache)
  3. Weak fuzzy match         -> use cached entry but flag for review
  4. Free MITRE CWE live-fill -> build entry, persist to cache, flag for review
  5. Nothing found            -> placeholder entry, flag for review

New entries are written back into the cache so the KB fills itself over time.
"""
from __future__ import annotations

from typing import List, Optional, Tuple

from .. import config
from ..models import Finding
from . import cwe_provider
from .matcher import CONFIDENT, REVIEW, Matcher
from .store import CacheStore


class ContentResolver:
    def __init__(self, store: Optional[CacheStore] = None, allow_network: bool = True):
        self.store = store or CacheStore()
        self.matcher = Matcher(self.store)
        self.allow_network = allow_network

    def _finding_from_entry(self, entry: dict, name: str, severity: Optional[str],
                            images: List[str], source: str, needs_review: bool,
                            score: float) -> Finding:
        sev = config.normalize_severity(severity) if severity else \
            config.normalize_severity(entry.get("default_severity", "INFORMATIONAL"))
        return Finding(
            name=entry.get("name", name).strip() or name,
            severity=sev,
            ease_of_exploitation=entry.get("ease_of_exploitation", "Moderate") or "Moderate",
            cwe=entry.get("cwe", ""),
            owasp_category=entry.get("owasp_category", ""),
            description=entry.get("description", ""),
            risk=entry.get("risk", ""),
            recommendation=entry.get("recommendation", ""),
            references=list(entry.get("references", []) or []),
            images=images or [],
            source=source,
            needs_review=needs_review,
            match_score=score,
        )

    def resolve(self, name: str, severity: Optional[str] = None,
                images: Optional[List[str]] = None) -> Finding:
        images = images or []

        # 1 & 2 & 3: cache (exact or fuzzy)
        key, score = self.matcher.best(name)
        if key is not None and score >= REVIEW:
            entry = self.store.get_by_key(key)
            if entry:
                needs_review = score < CONFIDENT
                return self._finding_from_entry(
                    entry, name, severity, images,
                    source="cache", needs_review=needs_review, score=score,
                )

        # 4: free CWE live-fill
        if self.allow_network:
            entry = cwe_provider.build_entry(name)
            if entry:
                self.store.put(name, entry, persist=True)
                self.matcher.refresh()
                return self._finding_from_entry(
                    entry, name, severity, images,
                    source="cwe", needs_review=True, score=score,
                )

        # 5: placeholder
        placeholder = {
            "name": name.strip(),
            "ease_of_exploitation": "Moderate",
            "cwe": "",
            "owasp_category": "",
            "default_severity": severity or "INFORMATIONAL",
            "description": "[To be completed] No cached or CWE content was found for "
                           f"'{name.strip()}'. Please add a description.",
            "risk": "[To be completed] Describe the business/security risk.",
            "recommendation": "[To be completed] Provide remediation guidance.",
            "references": [],
            "source": "placeholder",
        }
        return self._finding_from_entry(
            placeholder, name, severity, images,
            source="placeholder", needs_review=True, score=score,
        )

    def resolve_all(self, items: List[Tuple[str, Optional[str], List[str]]]) -> List[Finding]:
        """Resolve a batch of (name, severity, images) tuples."""
        return [self.resolve(n, s, imgs) for (n, s, imgs) in items]
