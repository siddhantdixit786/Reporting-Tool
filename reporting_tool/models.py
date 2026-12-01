"""Dataclasses for project metadata and findings."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from typing import List, Optional

from . import config


@dataclass
class Contact:
    name: str = ""
    email: str = ""
    organization: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "Contact":
        return cls(
            name=str(d.get("name", "")).strip(),
            email=str(d.get("email", "")).strip(),
            organization=str(d.get("organization", d.get("org", ""))).strip(),
        )

    @classmethod
    def parse_line(cls, line: str) -> Optional["Contact"]:
        """Parse a 'Name | email | Organization' line (web-form friendly)."""
        line = (line or "").strip()
        if not line:
            return None
        parts = [p.strip() for p in line.split("|")]
        while len(parts) < 3:
            parts.append("")
        return cls(name=parts[0], email=parts[1], organization=parts[2])


@dataclass
class ProjectMetadata:
    report_type: str = "web"
    organization: str = ""
    application_name: str = ""
    audit_type: str = "Grey Box Testing"
    audit_target: str = ""          # URL / package name / app name
    environment: str = "Production"
    classification: str = "Confidential"
    assessment_round: str = "First"
    audit_period: str = ""
    document_title: str = "Vulnerability Assessment & Penetration Testing Report"
    testers: List[Contact] = field(default_factory=list)
    client_contacts: List[Contact] = field(default_factory=list)
    analysts: List[str] = field(default_factory=list)
    app_description: str = ""
    login_details: str = ""
    report_date: str = field(default_factory=lambda: date.today().strftime("%d %B %Y"))

    def __post_init__(self):
        self.report_type = (self.report_type or "web").strip().lower()
        if self.report_type not in config.REPORT_TYPES:
            self.report_type = "web"

    @property
    def type_label(self) -> str:
        return config.REPORT_TYPE_LABELS.get(self.report_type, "Application")

    @property
    def target_label(self) -> str:
        return config.TARGET_LABEL.get(self.report_type, "Application")

    @property
    def application_type_value(self) -> str:
        return config.APPLICATION_TYPE_VALUE.get(self.report_type, "Application")

    @classmethod
    def from_dict(cls, d: dict) -> "ProjectMetadata":
        def contacts(value):
            out = []
            if isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        c = Contact.from_dict(item)
                    else:
                        c = Contact.parse_line(str(item))
                    if c and (c.name or c.email):
                        out.append(c)
            elif isinstance(value, str):
                for ln in value.splitlines():
                    c = Contact.parse_line(ln)
                    if c and (c.name or c.email):
                        out.append(c)
            return out

        def analysts(value):
            if isinstance(value, list):
                return [str(v).strip() for v in value if str(v).strip()]
            if isinstance(value, str):
                return [p.strip() for p in re.split(r"[\n,]", value) if p.strip()]
            return []

        return cls(
            report_type=str(d.get("report_type", "web")),
            organization=str(d.get("organization", "")).strip(),
            application_name=str(d.get("application_name", "")).strip(),
            audit_type=str(d.get("audit_type", "Grey Box Testing")).strip(),
            audit_target=str(d.get("audit_target", "")).strip(),
            environment=str(d.get("environment", "Production")).strip(),
            classification=str(d.get("classification", "Confidential")).strip(),
            assessment_round=str(d.get("assessment_round", "First")).strip(),
            audit_period=str(d.get("audit_period", "")).strip(),
            document_title=str(
                d.get("document_title", "Vulnerability Assessment & Penetration Testing Report")
            ).strip(),
            testers=contacts(d.get("testers")),
            client_contacts=contacts(d.get("client_contacts")),
            analysts=analysts(d.get("analysts")),
            app_description=str(d.get("app_description", "")).strip(),
            login_details=str(d.get("login_details", "")).strip(),
            report_date=str(d.get("report_date", date.today().strftime("%d %B %Y"))).strip(),
        )


@dataclass
class Finding:
    name: str
    severity: str = "INFORMATIONAL"
    ease_of_exploitation: str = "Moderate"
    cwe: str = ""
    owasp_category: str = ""
    affected: str = ""
    description: str = ""
    risk: str = ""
    recommendation: str = ""
    references: List[str] = field(default_factory=list)
    images: List[str] = field(default_factory=list)   # file paths for Evidence
    source: str = "cache"                              # cache | cwe | placeholder
    needs_review: bool = False
    match_score: float = 100.0

    def __post_init__(self):
        self.severity = config.normalize_severity(self.severity)

    @property
    def rank(self) -> int:
        return config.severity_rank(self.severity)
