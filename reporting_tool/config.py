"""Central configuration: report types, severities, colours and paths."""
from __future__ import annotations

import os

# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #
PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(PACKAGE_DIR, "data")
CACHE_PATH = os.path.join(DATA_DIR, "cache.yaml")            # shipped, read-only
LOCAL_CACHE_PATH = os.path.join(DATA_DIR, "cache.local.yaml")  # runtime-learned, git-ignored
STATIC_PATH = os.path.join(DATA_DIR, "static.yaml")

# --------------------------------------------------------------------------- #
# Report types
# --------------------------------------------------------------------------- #
REPORT_TYPES = ("web", "api", "android", "ios", "thick_client")

REPORT_TYPE_LABELS = {
    "web": "Web Application",
    "api": "API Application",
    "android": "Android Application",
    "ios": "iOS Application",
    "thick_client": "Thick Client Application",
}

# The "Application Type" value shown in the Document Summary table.
APPLICATION_TYPE_VALUE = {
    "web": "Web Application",
    "api": "API",
    "android": "Android Application",
    "ios": "iOS Application",
    "thick_client": "Thick Client",
}

# Label used for the target row in the Document Summary table + finding tables.
TARGET_LABEL = {
    "web": "Audit URL",
    "api": "Audit URL",
    "android": "Package Name",
    "ios": "Package Name",
    "thick_client": "Application",
}

# --------------------------------------------------------------------------- #
# Severity model
# --------------------------------------------------------------------------- #
# Ordered most-severe first (used for sorting findings and summary columns).
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]

SEVERITY_ALIASES = {
    "CRITICAL": "CRITICAL",
    "CRIT": "CRITICAL",
    "C": "CRITICAL",
    "HIGH": "HIGH",
    "H": "HIGH",
    "MEDIUM": "MEDIUM",
    "MED": "MEDIUM",
    "M": "MEDIUM",
    "LOW": "LOW",
    "L": "LOW",
    "INFORMATIONAL": "INFORMATIONAL",
    "INFO": "INFORMATIONAL",
    "INFORMATION": "INFORMATIONAL",
    "I": "INFORMATIONAL",
    "N/A": "INFORMATIONAL",
}

# --------------------------------------------------------------------------- #
# Colours (hex RGB, no leading '#') — extracted from the sample reports.
# --------------------------------------------------------------------------- #
SEVERITY_COLORS = {
    "CRITICAL": "C00000",
    "HIGH": "FF0000",
    "MEDIUM": "FFC000",
    "LOW": "92D050",
    "INFORMATIONAL": "00B0F0",
}

# Severity fills always use white text (per client direction).
SEVERITY_TEXT_COLORS = {
    "CRITICAL": "FFFFFF",
    "HIGH": "FFFFFF",
    "MEDIUM": "FFFFFF",
    "LOW": "FFFFFF",
    "INFORMATIONAL": "FFFFFF",
}

# Colours used for the coloured count counts in the Executive Summary sentence.
SEVERITY_COUNT_TEXT_COLORS = {
    "CRITICAL": "C00000",
    "HIGH": "EE0000",
    "MEDIUM": "FFC000",
    "LOW": "92D050",
    "INFORMATIONAL": "00B0F0",
}

# Default tester contacts (always shown in the Contact Details table). The third
# row is left blank for the client contact, to be filled in manually.
DEFAULT_CONTACTS = [
    ("Mr. Sarthi Shinde", "sarthi.shinde@audixindia.in",
     "Audix Techno Consulting Solutions Pvt Ltd"),
    ("Mr. Nikhil Raut", "nikhil.r@audixindia.in",
     "Audix Techno Consulting Solutions Pvt Ltd"),
]

DISTRIBUTION_HEADER_COLOR = "003399"
TABLE_HEADER_COLOR = "002060"
ALT_ROW_COLOR = "F2F2F2"
STATUS_OPEN_COLOR = "FF5050"
STATUS_SAFE_COLOR = "92D050"
STATUS_UNSAFE_COLOR = "FF5050"
HEADING_COLOR = "003366"
FINDING_TITLE_COLOR = "000000"

DEFAULT_FONT = "Calibri"

# Asset noun used in the Executive Summary sentences, per report type.
ASSET_WORD = {
    "web": "web",
    "api": "API",
    "android": "mobile",
    "ios": "mobile",
    "thick_client": "thick client",
}


def asset_word(report_type: str) -> str:
    return ASSET_WORD.get(report_type, "web")


def box_type(audit_type: str) -> str:
    """Derive the 'Grey/Black/White Box' prefix from the audit type string."""
    a = (audit_type or "").lower()
    if "black" in a:
        return "Black"
    if "white" in a:
        return "White"
    return "Grey"


# Generic OWASP category fallback, matched against the vulnerability name / CWE.
# Keys are (keywords tuple, OWASP category). First match wins.
_OWASP_KEYWORD_FALLBACK = [
    (("sql injection", "command injection", "ldap", "xpath", "injection",
      "xss", "cross site scripting", "cross-site scripting"), "Injection"),
    (("ssrf", "server side request forgery", "server-side request forgery"),
     "Server-Side Request Forgery (SSRF)"),
    (("csrf", "cross site request forgery", "clickjacking", "cors",
      "host header", "http method", "security header", "directory listing",
      "banner", "version disclosure", "server name", "autocomplete",
      "cache", "misconfigur", "default", "verbose error", "error handling",
      "stack trace", "trace method", "internal ip"), "Security Misconfiguration"),
    (("idor", "insecure direct object", "broken access", "authorization",
      "privilege", "forced browsing", "path traversal", "directory traversal",
      "bola", "object level"), "Broken Access Control"),
    (("ssl", "tls", "cipher", "encryption", "crypto", "cleartext", "clear text",
      "plaintext", "sensitive data", "hardcoded", "hard coded", "hard-coded",
      "weak hash", "certificate"), "Cryptographic Failures"),
    (("password", "brute force", "rate limit", "otp", "session fixation",
      "session timeout", "concurrent login", "account lockout",
      "authentication", "username enumeration", "user enumeration",
      "captcha", "mfa", "2fa", "credential"),
     "Identification and Authentication Failures"),
    (("deserialization", "integrity", "unsigned", "supply chain", "update"),
     "Software and Data Integrity Failures"),
    (("outdated", "obsolete", "deprecated", "end of life", "unmaintained",
      "vulnerable component", "known vulnerab"), "Vulnerable and Outdated Components"),
    (("logging", "monitoring", "audit log", "log "),
     "Security Logging and Monitoring Failures"),
    (("business logic", "insecure design", "race condition", "workflow"),
     "Insecure Design"),
]


def guess_owasp_category(name: str, cwe: str = "") -> str:
    """Best-effort generic OWASP category for a vulnerability name/CWE."""
    text = f"{name} {cwe}".lower()
    for keywords, category in _OWASP_KEYWORD_FALLBACK:
        if any(k in text for k in keywords):
            return category
    return "Security Misconfiguration"


def normalize_severity(value: str) -> str:
    """Map an arbitrary severity string to a canonical severity."""
    if not value:
        return "INFORMATIONAL"
    key = str(value).strip().upper()
    return SEVERITY_ALIASES.get(key, key if key in SEVERITY_ORDER else "INFORMATIONAL")


def severity_rank(severity: str) -> int:
    """Sort key — lower number = more severe."""
    sev = normalize_severity(severity)
    try:
        return SEVERITY_ORDER.index(sev)
    except ValueError:
        return len(SEVERITY_ORDER)
