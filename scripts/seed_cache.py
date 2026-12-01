"""Seed the vulnerability content cache from the sample VAPT reports.

Extracts every 10-row finding table (Severity / Ease / CWE / OWASP / Affected /
Description / Risk / Evidence / Recommendation / References) from the sample
reports and writes a YAML cache keyed by a normalized vulnerability name.

Also builds the static boilerplate YAML (OWASP per type, CWE-25, secure coding
guidelines, risk matrix) from _static.json.

Usage:  python scripts/seed_cache.py
"""
from __future__ import annotations

import json
import os
import re
import sys

import yaml
from docx import Document
from docx.document import Document as _Doc
from docx.table import Table
from docx.text.paragraph import Paragraph
from docx.oxml.ns import qn

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from reporting_tool import config  # noqa: E402

SAMPLES = os.path.join(ROOT, "_samples", "Reports")
SAMPLE_FILES = [
    "Web Application Report.docx",
    "API Application report.docx",
    "Android application report.docx",
    "IOS Application Report .docx",
    "IOS app2 REPORT.docx",
    "Thick client report.docx",
]

# Map the finding-table label (col 0) to the Finding field it populates.
ROW_LABELS = {
    "severity": "severity",
    "ease of exploitation": "ease_of_exploitation",
    "ease of exploit": "ease_of_exploitation",
    "cwe/sans": "cwe",
    "cwe / sans": "cwe",
    "cwe": "cwe",
    "owasp category": "owasp_category",
    "owasp": "owasp_category",
    "vulnerable systems or app": "affected",
    "vulnerable systems": "affected",
    "affected": "affected",
    "description": "description",
    "risk": "risk",
    "evidence": "_evidence",
    "recommendation": "recommendation",
    "recommendations": "recommendation",
    "references": "references",
    "reference": "references",
}


def iter_block_items(parent):
    if isinstance(parent, _Doc):
        body = parent.element.body
    else:
        body = parent._tc
    for child in body.iterchildren():
        if child.tag == qn("w:p"):
            yield Paragraph(child, parent)
        elif child.tag == qn("w:tbl"):
            yield Table(child, parent)


def cell_text(cell) -> str:
    parts = [p.text.strip() for p in cell.paragraphs]
    return "\n".join(p for p in parts if p).strip()


def clean_title(name: str) -> str:
    """Strip leading numbering like '2. ', '3) ', 'A1 - ' from a finding title."""
    name = name.strip()
    name = re.sub(r"^\s*\d+\s*[.)\-:]\s*", "", name)
    return name.strip()


def normalize_key(name: str) -> str:
    key = clean_title(name).lower().strip()
    key = re.sub(r"[^a-z0-9]+", " ", key)
    return re.sub(r"\s+", " ", key).strip()


def is_finding_table(t: Table) -> bool:
    if len(t.columns) != 2 or len(t.rows) < 8:
        return False
    first = cell_text(t.rows[0].cells[0]).lower()
    return first.startswith("severity")


def preceding_title(blocks, idx) -> str:
    """Walk backwards to find the finding title paragraph before the table."""
    for j in range(idx - 1, max(idx - 6, -1), -1):
        b = blocks[j]
        if isinstance(b, Paragraph):
            txt = b.text.strip()
            if txt and not txt.lower().startswith("detailed"):
                return txt
    return ""


def parse_finding_table(t: Table) -> dict:
    data = {}
    for row in t.rows:
        label = cell_text(row.cells[0]).lower().strip().rstrip(":")
        field = ROW_LABELS.get(label)
        if not field:
            # tolerate trailing punctuation / whitespace variants
            field = ROW_LABELS.get(re.sub(r"\s+", " ", label))
        if not field:
            continue
        value = cell_text(row.cells[1])
        if field == "_evidence":
            continue  # evidence images are project-specific, skip
        if field == "references":
            refs = [r.strip() for r in re.split(r"[\n;]", value) if r.strip()]
            data["references"] = refs
        else:
            data[field] = value
    return data


def merge_entry(existing: dict, new: dict) -> dict:
    """Prefer the entry with the most complete (longest) text fields."""
    if not existing:
        return new
    score_old = len(existing.get("description", "")) + len(existing.get("recommendation", ""))
    score_new = len(new.get("description", "")) + len(new.get("recommendation", ""))
    return new if score_new > score_old else existing


def build_cache() -> dict:
    cache = {}
    for fname in SAMPLE_FILES:
        path = os.path.join(SAMPLES, fname)
        if not os.path.exists(path):
            print(f"  ! missing sample: {fname}")
            continue
        doc = Document(path)
        blocks = list(iter_block_items(doc))
        count = 0
        for idx, block in enumerate(blocks):
            if isinstance(block, Table) and is_finding_table(block):
                title = preceding_title(blocks, idx)
                if not title:
                    continue
                parsed = parse_finding_table(block)
                if not parsed.get("description"):
                    continue
                key = normalize_key(title)
                entry = {
                    "name": clean_title(title),
                    "ease_of_exploitation": parsed.get("ease_of_exploitation", "Moderate"),
                    "cwe": parsed.get("cwe", ""),
                    "owasp_category": parsed.get("owasp_category", ""),
                    "default_severity": config.normalize_severity(parsed.get("severity", "")),
                    "description": parsed.get("description", ""),
                    "risk": parsed.get("risk", ""),
                    "recommendation": parsed.get("recommendation", ""),
                    "references": parsed.get("references", []),
                    "source": "seed",
                }
                cache[key] = merge_entry(cache.get(key), entry)
                count += 1
        print(f"  {fname}: {count} finding tables")
    return cache


def build_static() -> dict:
    static_json = os.path.join(ROOT, "_static.json")
    with open(static_json, encoding="utf-8") as f:
        raw = json.load(f)

    # OWASP per type
    owasp = {}
    for key, val in raw["owasp"].items():
        owasp[key] = {
            "label": val["label"].replace("\u2013", "-"),
            "items": [{"id": i["id"], "category": i["category"]} for i in val["items"]],
        }

    # CWE-25
    cwe25 = [
        {"rank": r[0], "id": r[1], "name": r[2]}
        for r in raw["cwe25"]["items"]
    ]

    # Secure coding: paras = [intro, 22 short titles, then title/desc pairs...]
    paras = raw["secure_coding_raw"]
    intro = paras[0] if paras else ""
    # the detailed pairs start after the 22 short titles (index 1..22)
    detail = paras[23:]
    guidelines = []
    i = 0
    while i + 1 < len(detail):
        title = detail[i]
        desc = detail[i + 1]
        guidelines.append({"title": title, "description": desc})
        i += 2
    if not guidelines:  # fallback: just the 22 titles
        guidelines = [{"title": t, "description": ""} for t in paras[1:23]]

    # Risk matrix
    rm = raw["risk_matrix"]
    risk_matrix = {
        "paragraphs": [p for p in rm["paragraphs"] if p not in ("Application Pre-requisites", "Abbreviation", "Abbreviations")],
        "table": [[c.replace("\n", " ").strip() for c in row] for row in (rm["table"] or [])],
    }

    return {
        "owasp": owasp,
        "cwe25": cwe25,
        "secure_coding": {"intro": intro, "guidelines": guidelines},
        "risk_matrix": risk_matrix,
    }


def main():
    os.makedirs(config.DATA_DIR, exist_ok=True)

    print("Building cache from sample reports...")
    cache = build_cache()
    with open(config.CACHE_PATH, "w", encoding="utf-8") as f:
        yaml.safe_dump(cache, f, allow_unicode=True, sort_keys=True, width=100)
    print(f"-> {len(cache)} unique vulnerabilities written to {config.CACHE_PATH}")

    print("Building static boilerplate...")
    static = build_static()
    with open(config.STATIC_PATH, "w", encoding="utf-8") as f:
        yaml.safe_dump(static, f, allow_unicode=True, sort_keys=False, width=100)
    print(f"-> static content written to {config.STATIC_PATH}")
    print(f"   owasp types: {list(static['owasp'])}")
    print(f"   cwe25: {len(static['cwe25'])} | guidelines: {len(static['secure_coding']['guidelines'])}")


if __name__ == "__main__":
    main()
