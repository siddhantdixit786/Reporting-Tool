"""Free live-fill provider backed by the MITRE CWE REST API (no API key).

Maps a vulnerability name to a CWE id (via an embedded CWE-in-name parser plus a
curated keyword map), fetches the structured CWE entry, and maps it to the
finding fields (description / risk / recommendation / references). References are
real URLs taken from the CWE entry, so they are never hallucinated.
"""
from __future__ import annotations

import re
from typing import Optional

import requests

API = "https://cwe-api.mitre.org/api/v1/cwe/weakness/{cwe_id}"
TIMEOUT = 20

# Curated keyword -> CWE id mapping for common vulnerability names.
KEYWORD_CWE = [
    (("sql injection", "sqli"), "89"),
    (("cross site scripting", "xss"), "79"),
    (("command injection", "os command", "rce", "remote code execution"), "77"),
    (("ldap injection",), "90"),
    (("xml external entity", "xxe"), "611"),
    (("server side request forgery", "ssrf"), "918"),
    (("path traversal", "directory traversal"), "22"),
    (("directory listing",), "548"),
    (("cross site request forgery", "csrf"), "352"),
    (("clickjacking", "ui redress"), "1021"),
    (("open redirect",), "601"),
    (("session fixation",), "384"),
    (("insecure deserialization", "deserialization"), "502"),
    (("hardcoded", "hard coded", "hard-coded"), "798"),
    (("sensitive data exposure", "information disclosure", "internal ip"), "200"),
    (("weak password", "password policy"), "521"),
    (("weak cipher", "weak encryption", "weak crypto", "ssl", "tls"), "326"),
    (("clear text", "cleartext", "plaintext transmission"), "319"),
    (("missing http", "security header", "missing header"), "693"),
    (("cookie", "httponly", "secure flag"), "1004"),
    (("brute force", "rate limit", "otp flooding", "no rate"), "307"),
    (("improper authentication", "authentication bypass"), "287"),
    (("improper authorization", "broken access", "idor", "authorization"), "285"),
    (("privilege escalation",), "269"),
    (("input validation", "improper input"), "20"),
    (("error handling", "verbose error", "stack trace"), "209"),
    (("version disclosure", "server name", "banner"), "200"),
    (("cors", "cross origin"), "942"),
    (("unmaintained", "outdated component", "obsolete", "end of life", "deprecated"), "1104"),
    (("jailbreak", "rooted", "root detection"), "919"),
    (("ssl pinning", "certificate pinning"), "295"),
    (("debug", "debuggable"), "489"),
    (("backup", "allowbackup"), "530"),
    (("logging", "insufficient log"), "778"),
]


def _strip_html(text: str) -> str:
    if not text:
        return ""
    text = re.sub(r"<[^>]+>", "", text)
    return re.sub(r"\s+", " ", text).strip()


def cwe_id_from_name(name: str) -> Optional[str]:
    """Extract an explicit CWE id from the name, or map via keywords."""
    m = re.search(r"cwe[-\s]?(\d+)", name, re.IGNORECASE)
    if m:
        return m.group(1)
    low = name.lower()
    for keywords, cwe in KEYWORD_CWE:
        if any(k in low for k in keywords):
            return cwe
    return None


def fetch_cwe(cwe_id: str) -> Optional[dict]:
    try:
        resp = requests.get(API.format(cwe_id=cwe_id), timeout=TIMEOUT)
        if resp.status_code != 200:
            return None
        data = resp.json()
        weaknesses = data.get("Weaknesses") or []
        return weaknesses[0] if weaknesses else None
    except (requests.RequestException, ValueError):
        return None


def _risk_from_consequences(weakness: dict) -> str:
    parts = []
    for c in weakness.get("CommonConsequences", [])[:3]:
        scope = ", ".join(c.get("Scope", []))
        impact = ", ".join(c.get("Impact", []))
        note = _strip_html(c.get("Note", ""))
        seg = ""
        if scope or impact:
            seg = f"{scope}: {impact}".strip(": ").strip()
        if note:
            seg = f"{seg}. {note}" if seg else note
        if seg:
            parts.append(seg)
    return " ".join(parts).strip()


def _recommendation_from_mitigations(weakness: dict) -> str:
    parts = []
    for m in weakness.get("PotentialMitigations", [])[:4]:
        desc = _strip_html(m.get("Description", ""))
        if desc:
            phase = ", ".join(m.get("Phase", [])) if isinstance(m.get("Phase"), list) else m.get("Phase", "")
            parts.append(f"[{phase}] {desc}" if phase else desc)
    return "\n".join(parts).strip()


def _references_from_cwe(weakness: dict, cwe_id: str) -> list:
    refs = [f"https://cwe.mitre.org/data/definitions/{cwe_id}.html"]
    for r in weakness.get("References", [])[:4]:
        url = r.get("URL")
        if url and url not in refs:
            refs.append(url)
    return refs


def _owasp_from_taxonomy(weakness: dict) -> str:
    for t in weakness.get("TaxonomyMappings", []):
        if str(t.get("TaxonomyName", "")).upper().startswith("OWASP"):
            return t.get("EntryName", "")
    return ""


def build_entry(name: str) -> Optional[dict]:
    """Return a cache-shaped entry for ``name`` from the CWE API, or None."""
    cwe_id = cwe_id_from_name(name)
    if not cwe_id:
        return None
    weakness = fetch_cwe(cwe_id)
    if not weakness:
        return None

    description = _strip_html(weakness.get("Description", ""))
    ext = _strip_html(weakness.get("ExtendedDescription", ""))
    if ext:
        description = f"{description} {ext}".strip()

    likelihood = (weakness.get("LikelihoodOfExploit") or "").strip()
    ease = {
        "High": "Easy",
        "Medium": "Moderate",
        "Low": "Difficult",
    }.get(likelihood, "Moderate")

    return {
        "name": name.strip(),
        "ease_of_exploitation": ease,
        "cwe": f"CWE-{cwe_id}: {weakness.get('Name', '')}".strip(),
        "owasp_category": _owasp_from_taxonomy(weakness),
        "default_severity": "MEDIUM",
        "description": description,
        "risk": _risk_from_consequences(weakness),
        "recommendation": _recommendation_from_mitigations(weakness),
        "references": _references_from_cwe(weakness, cwe_id),
        "source": "cwe",
    }
