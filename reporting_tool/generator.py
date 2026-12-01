"""High-level orchestration: inputs -> content resolution -> .docx report."""
from __future__ import annotations

from typing import List, Optional, Tuple

from .builders.document import ReportBuilder
from .content.resolver import ContentResolver
from .content.store import CacheStore
from .inputs.excel_loader import load_excel
from .inputs.poc_zip_loader import load_poc_zip
from .models import Finding, ProjectMetadata


def build_report(metadata: ProjectMetadata,
                 items: List[Tuple[str, Optional[str], List[str]]],
                 output_path: str,
                 resolver: Optional[ContentResolver] = None,
                 allow_network: bool = True) -> dict:
    """Resolve ``items`` into findings and write a .docx report.

    items: list of (vulnerability_name, severity_or_None, [image_paths]).
    Returns a summary dict (counts, per-finding source/review flags).
    """
    resolver = resolver or ContentResolver(store=CacheStore(), allow_network=allow_network)
    findings: List[Finding] = resolver.resolve_all(items)

    builder = ReportBuilder(metadata, findings)
    doc = builder.build()
    doc.save(output_path)

    return {
        "output_path": output_path,
        "report_type": metadata.report_type,
        "counts": builder.severity_counts(),
        "findings": [
            {
                "name": f.name,
                "severity": f.severity,
                "source": f.source,
                "needs_review": f.needs_review,
                "match_score": round(f.match_score, 1),
                "images": len(f.images),
            }
            for f in builder.findings
        ],
    }


def build_from_excel(metadata: ProjectMetadata, excel_path: str, output_path: str,
                     allow_network: bool = True) -> dict:
    pairs = load_excel(excel_path)
    items = [(name, severity, []) for (name, severity) in pairs]
    return build_report(metadata, items, output_path, allow_network=allow_network)


def build_from_poc_zip(metadata: ProjectMetadata, zip_path: str, output_path: str,
                       allow_network: bool = True) -> dict:
    with load_poc_zip(zip_path) as bundle:
        items = [(name, None, list(images)) for (name, images) in bundle.items()]
        return build_report(metadata, items, output_path, allow_network=allow_network)
