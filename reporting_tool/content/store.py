"""Cache store: a layered, self-filling vulnerability knowledge base.

Two layers are combined:

* **Shipped cache** (``cache.yaml``) — the curated, version-controlled knowledge
  base. Treated as read-only at runtime so it never changes on ``git pull``.
* **Local cache** (``cache.local.yaml``) — runtime-learned entries (e.g. content
  fetched live from the MITRE CWE API). This file is git-ignored and is the
  ONLY file written to at runtime.

Lookups check the local layer first, then the shipped layer, so locally-learned
or corrected entries transparently override the shipped ones.
"""
from __future__ import annotations

import os
import re
import threading
from typing import Dict, Optional

import yaml

from .. import config

_LOCK = threading.Lock()


def normalize_key(name: str) -> str:
    """Canonical lookup key for a vulnerability name."""
    name = (name or "").strip()
    name = re.sub(r"^\s*\d+\s*[.)\-:]\s*", "", name)   # drop leading numbering
    key = re.sub(r"[^a-z0-9]+", " ", name.lower())
    return re.sub(r"\s+", " ", key).strip()


def _read_yaml(path: str) -> Dict[str, dict]:
    try:
        with open(path, encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except FileNotFoundError:
        return {}


def _default_local_path(path: str) -> str:
    """Derive the writable local-cache path next to the shipped cache.

    e.g. ``.../cache.yaml`` -> ``.../cache.local.yaml`` (kept beside the source
    file so temporary/test caches stay isolated too).
    """
    base, ext = os.path.splitext(path)
    return f"{base}.local{ext}"


class CacheStore:
    """Layered YAML-backed vulnerability knowledge base.

    The shipped layer is read-only; all writes go to the local layer only.
    """

    def __init__(self, path: str = config.CACHE_PATH,
                 local_path: Optional[str] = None):
        self.path = path                                   # shipped (read-only)
        self.local_path = local_path or _default_local_path(path)
        self._shipped: Dict[str, dict] = {}
        self._local: Dict[str, dict] = {}
        self.load()

    # -- load/save --------------------------------------------------------
    def load(self):
        self._shipped = _read_yaml(self.path)
        self._local = _read_yaml(self.local_path)

    def save(self):
        """Persist ONLY the runtime-learned entries to the local cache file."""
        if not self._local:
            return
        with _LOCK:
            os.makedirs(os.path.dirname(self.local_path) or ".", exist_ok=True)
            with open(self.local_path, "w", encoding="utf-8") as f:
                yaml.safe_dump(self._local, f, allow_unicode=True,
                               sort_keys=True, width=100)

    def _merged(self) -> Dict[str, dict]:
        merged = dict(self._shipped)
        merged.update(self._local)          # local overrides shipped
        return merged

    # -- lookup -----------------------------------------------------------
    def get(self, name: str) -> Optional[dict]:
        key = normalize_key(name)
        return self._local.get(key) or self._shipped.get(key)

    def get_by_key(self, key: str) -> Optional[dict]:
        return self._local.get(key) or self._shipped.get(key)

    def keys(self):
        return self._merged().keys()

    def names(self):
        return [e.get("name", k) for k, e in self._merged().items()]

    def __contains__(self, name: str) -> bool:
        key = normalize_key(name)
        return key in self._local or key in self._shipped

    def __len__(self):
        return len(self._merged())

    # -- mutation ---------------------------------------------------------
    def put(self, name: str, entry: dict, persist: bool = True):
        """Add/overwrite a runtime-learned entry (local layer only)."""
        self._local[normalize_key(name)] = entry
        if persist:
            self.save()
