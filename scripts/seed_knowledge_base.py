"""Merge the curated knowledge base (scripts/knowledge_base.py) into the cache.

Existing cache entries are only overwritten when the curated entry is more
complete (longer Description + Recommendation), so high-quality sample-derived
content is preserved while coverage is expanded.

Usage:  python scripts/seed_knowledge_base.py
"""
from __future__ import annotations

import os
import re
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from reporting_tool import config  # noqa: E402
from knowledge_base import KB      # noqa: E402  (scripts/ is on sys.path)


def normalize_key(name: str) -> str:
    name = (name or "").strip()
    name = re.sub(r"^\s*\d+\s*[.)\-:]\s*", "", name)
    key = re.sub(r"[^a-z0-9]+", " ", name.lower())
    return re.sub(r"\s+", " ", key).strip()


def completeness(entry: dict) -> int:
    return len(entry.get("description", "")) + len(entry.get("recommendation", ""))


def main():
    with open(config.CACHE_PATH, encoding="utf-8") as f:
        cache = yaml.safe_load(f) or {}

    added, upgraded, skipped = 0, 0, 0
    for item in KB:
        key = normalize_key(item["name"])
        entry = {
            "name": item["name"],
            "ease_of_exploitation": item.get("ease_of_exploitation", "Moderate"),
            "cwe": item.get("cwe", ""),
            "owasp_category": item.get("owasp_category", ""),
            "default_severity": config.normalize_severity(item.get("default_severity", "MEDIUM")),
            "description": item.get("description", ""),
            "risk": item.get("risk", ""),
            "recommendation": item.get("recommendation", ""),
            "references": list(item.get("references", [])),
            "source": "curated",
        }
        existing = cache.get(key)
        if existing is None:
            cache[key] = entry
            added += 1
        elif completeness(entry) > completeness(existing) or not existing.get("owasp_category"):
            # Preserve existing references if the curated set is empty.
            if not entry["references"] and existing.get("references"):
                entry["references"] = existing["references"]
            cache[key] = entry
            upgraded += 1
        else:
            # Backfill a missing OWASP category onto the richer existing entry.
            if not existing.get("owasp_category") and entry["owasp_category"]:
                existing["owasp_category"] = entry["owasp_category"]
                upgraded += 1
            else:
                skipped += 1

    with open(config.CACHE_PATH, "w", encoding="utf-8") as f:
        yaml.safe_dump(cache, f, allow_unicode=True, sort_keys=True, width=100)

    print(f"Knowledge base merged into {config.CACHE_PATH}")
    print(f"  curated entries: {len(KB)}")
    print(f"  added: {added} | upgraded: {upgraded} | skipped (kept existing): {skipped}")
    print(f"  total cache entries: {len(cache)}")


if __name__ == "__main__":
    main()
