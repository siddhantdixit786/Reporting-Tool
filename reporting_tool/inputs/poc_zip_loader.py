"""Load proof-of-concept screenshots from a zip archive.

Primary convention: one sub-folder per vulnerability, screenshots inside, e.g.

    pocs.zip
    |- SSL Pinning Bypass via Frida/
    |    |- 01_step.png
    |    |- 02_step.png
    |- Weak Password Policy/
    |    |- evidence.png

The folder name is the vulnerability name; images are ordered by natural sort.

Fallback for flat zips (no sub-folders): the vulnerability name is derived from
the file name with any trailing numbering removed, e.g. ``Session_Fixation_01.png``
and ``Session_Fixation_02.png`` group under "Session Fixation".
"""
from __future__ import annotations

import os
import re
import shutil
import tempfile
import zipfile
from typing import Dict, List

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp"}


def _natural_key(text: str):
    return [int(p) if p.isdigit() else p.lower() for p in re.split(r"(\d+)", text)]


def _clean_name(raw: str) -> str:
    name = raw.replace("_", " ").replace("-", " ")
    name = re.sub(r"\s+", " ", name).strip()
    return name


def _strip_trailing_number(filename_stem: str) -> str:
    """'Session_Fixation_01' -> 'Session Fixation'."""
    stem = re.sub(r"[\s_\-]*\d+$", "", filename_stem)
    return _clean_name(stem)


class POCBundle:
    """Holds extracted screenshots grouped by vulnerability name.

    Acts as a context manager so the temp extraction dir is cleaned up::

        with load_poc_zip(path) as bundle:
            for name, images in bundle.items():
                ...
    """

    def __init__(self, mapping: Dict[str, List[str]], tmpdir: str):
        self._mapping = mapping
        self._tmpdir = tmpdir

    def items(self):
        return self._mapping.items()

    def __iter__(self):
        return iter(self._mapping)

    def __len__(self):
        return len(self._mapping)

    def __getitem__(self, key):
        return self._mapping[key]

    def as_dict(self) -> Dict[str, List[str]]:
        return dict(self._mapping)

    def cleanup(self):
        if self._tmpdir and os.path.isdir(self._tmpdir):
            shutil.rmtree(self._tmpdir, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.cleanup()
        return False


def load_poc_zip(path: str) -> POCBundle:
    tmpdir = tempfile.mkdtemp(prefix="poc_")
    with zipfile.ZipFile(path) as zf:
        zf.extractall(tmpdir)

    # If the archive wraps everything in a single top folder, descend into it.
    root = tmpdir
    entries = [e for e in os.listdir(root) if not e.startswith("__MACOSX")]
    if len(entries) == 1 and os.path.isdir(os.path.join(root, entries[0])):
        # only descend if that single folder itself contains subfolders/images
        root = os.path.join(root, entries[0])

    grouped: Dict[str, List[str]] = {}

    # Pass 1: folder-per-vulnerability
    for entry in sorted(os.listdir(root)):
        if entry.startswith("__MACOSX") or entry.startswith("."):
            continue
        full = os.path.join(root, entry)
        if os.path.isdir(full):
            images = []
            for dirpath, _dirs, files in os.walk(full):
                for fn in files:
                    if os.path.splitext(fn)[1].lower() in IMAGE_EXTS:
                        images.append(os.path.join(dirpath, fn))
            images.sort(key=lambda p: _natural_key(os.path.basename(p)))
            if images:
                grouped[_clean_name(entry)] = images

    # Pass 2: flat image files at the root (fallback grouping by filename prefix)
    flat: Dict[str, List[str]] = {}
    for entry in sorted(os.listdir(root)):
        full = os.path.join(root, entry)
        if os.path.isfile(full) and os.path.splitext(entry)[1].lower() in IMAGE_EXTS:
            vuln = _strip_trailing_number(os.path.splitext(entry)[0])
            flat.setdefault(vuln, []).append(full)
    for vuln, imgs in flat.items():
        imgs.sort(key=lambda p: _natural_key(os.path.basename(p)))
        grouped.setdefault(vuln, []).extend(imgs)

    return POCBundle(grouped, tmpdir)
