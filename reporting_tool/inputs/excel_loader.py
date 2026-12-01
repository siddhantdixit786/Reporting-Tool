"""Load findings from an Excel file with two columns: Vulnerability Name, Severity."""
from __future__ import annotations

from typing import List, Tuple

from openpyxl import load_workbook

from .. import config

# Header keywords used to detect (and skip) a header row and locate columns.
NAME_HEADERS = {"vulnerability", "vulnerability name", "name", "finding", "title", "vuln"}
SEVERITY_HEADERS = {"severity", "risk", "rating", "risk rating"}


def _looks_like_header(row) -> bool:
    cells = [str(c).strip().lower() for c in row if c is not None]
    if not cells:
        return False
    joined = " ".join(cells)
    return any(h in joined for h in NAME_HEADERS) and any(
        h in joined for h in SEVERITY_HEADERS
    )


def load_excel(path: str) -> List[Tuple[str, str]]:
    """Return an ordered, de-duplicated list of (vulnerability_name, severity).

    - Column 1 = vulnerability name, Column 2 = severity (case/format tolerant).
    - A header row, if present, is skipped automatically.
    - Blank rows are ignored; later duplicates (same name) are dropped.
    """
    wb = load_workbook(path, read_only=True, data_only=True)
    ws = wb.active

    rows = list(ws.iter_rows(values_only=True))
    wb.close()
    if not rows:
        return []

    # Detect and locate columns from a header row if present.
    name_col, sev_col = 0, 1
    start = 0
    if _looks_like_header(rows[0]):
        header = [str(c).strip().lower() if c is not None else "" for c in rows[0]]
        for i, h in enumerate(header):
            if any(k == h or k in h for k in NAME_HEADERS):
                name_col = i
                break
        for i, h in enumerate(header):
            if any(k == h or k in h for k in SEVERITY_HEADERS):
                sev_col = i
                break
        start = 1

    out: List[Tuple[str, str]] = []
    seen = set()
    for row in rows[start:]:
        if row is None:
            continue
        name = row[name_col] if name_col < len(row) else None
        sev = row[sev_col] if sev_col < len(row) else None
        if name is None or str(name).strip() == "":
            continue
        name = str(name).strip()
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        severity = config.normalize_severity(str(sev).strip() if sev is not None else "")
        out.append((name, severity))
    return out
