"""Assemble the full VAPT report .docx from metadata + findings + static data.

Formatting follows the latest client feedback:

Heading sizes (all coloured #003366):
  Document Summary 12, Contact Details 12, Table of Contents 14,
  Executive Summary 16, Vulnerability Distribution with Risk 11,
  Vulnerability Graph 11, Mitigation Tracker 16, Detailed Report 16,
  finding names 12, OWASP 16, SANS/CWE 25 16, Secure Coding 16,
  Interpreting Risk Ratings 16, Abbreviations 16, Application Pre-requisites 16.

Table-of-contents references (real Word Heading styles, picked up by the TOC
field) are applied ONLY to: Executive Summary, Mitigation Tracker, Detailed
Report, each finding name, OWASP, SANS/CWE 25, Secure Coding Guidelines,
Interpreting Risk Ratings, Abbreviations, Application Pre-requisites. All other
section titles are direct-formatted paragraphs so they do not appear in the TOC.

All table content is Calibri 10pt with zero paragraph spacing. Each major
section and each finding starts on a fresh page.
"""
from __future__ import annotations

import os
from datetime import date, datetime
from typing import Dict, List

import yaml
from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt

from .. import config
from ..models import Finding, ProjectMetadata
from . import styles


def _load_static() -> dict:
    with open(config.STATIC_PATH, encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


FINDING_ROWS = [
    ("Severity", "severity"),
    ("Ease of Exploitation", "ease_of_exploitation"),
    ("CWE/SANS", "cwe"),
    ("OWASP Category", "owasp_category"),
    ("Vulnerable Systems or App", "affected"),
    ("Description", "description"),
    ("Risk", "risk"),
    ("Evidence", "_evidence"),
    ("Recommendation", "recommendation"),
    ("References", "_references"),
]

# Page geometry matches the sample reports: A4 with narrow (~0.5") side
# margins so content sits close to the page edge.
PAGE_WIDTH_A4_IN = 8.268
PAGE_HEIGHT_A4_IN = 11.693
SIDE_MARGIN_IN = 0.5
TOP_BOTTOM_MARGIN_IN = 1.0
PAGE_WIDTH_IN = round(PAGE_WIDTH_A4_IN - 2 * SIDE_MARGIN_IN, 3)  # usable width
BODY_SIZE = 10


def _scale(widths, target=PAGE_WIDTH_IN):
    """Scale a list of column widths proportionally so they sum to ``target``."""
    total = sum(widths)
    if total <= 0:
        return widths
    return [round(w * target / total, 3) for w in widths]


def _ordinal(day: int) -> str:
    if 11 <= day % 100 <= 13:
        return f"{day}th"
    suffix = {1: "st", 2: "nd", 3: "rd"}.get(day % 10, "th")
    return f"{day}{suffix}"


def _format_long_date(value: str) -> str:
    value = (value or "").strip()
    if not value:
        today = date.today()
        return f"{today.strftime('%B')} {_ordinal(today.day)}, {today.year}"
    for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%d %B %Y", "%d %b %Y",
                "%B %d, %Y", "%b %d, %Y"):
        try:
            d = datetime.strptime(value, fmt).date()
            return f"{d.strftime('%B')} {_ordinal(d.day)}, {d.year}"
        except ValueError:
            continue
    return value


class ReportBuilder:
    def __init__(self, metadata: ProjectMetadata, findings: List[Finding],
                 static: dict = None):
        self.meta = metadata
        self.findings = sorted(findings, key=lambda f: (f.rank, f.name.lower()))
        self.static = static or _load_static()
        self.doc = Document()
        self._setup_base_styles()

    # ------------------------------------------------------------------ #
    # Computed helpers
    # ------------------------------------------------------------------ #
    def severity_counts(self) -> Dict[str, int]:
        counts = {s: 0 for s in config.SEVERITY_ORDER}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def _count_sentence(self) -> str:
        c = self.severity_counts()
        return (
            f"The test found {c['CRITICAL']} Critical, {c['HIGH']} High, "
            f"{c['MEDIUM']} Medium, {c['LOW']} Low and {c['INFORMATIONAL']} "
            f"Informational risk vulnerabilities. These are summarized below."
        )

    def _add_count_paragraph(self):
        """Add the count sentence with each '<n> <Severity>' segment bold and
        colour-coded, using the new phrasing."""
        c = self.severity_counts()
        p = self.doc.add_paragraph()
        p.alignment = styles.ALIGN_JUSTIFY
        p.paragraph_format.space_after = Pt(4)
        p.paragraph_format.space_before = Pt(0)

        def add(text, *, bold=False, color=None):
            run = p.add_run(text)
            run.bold = bold
            styles._apply_run_font(run)
            run.font.size = Pt(BODY_SIZE)
            if color:
                styles.set_run_color(run, color)

        segments = [
            ("CRITICAL", "Critical"),
            ("HIGH", "High"),
            ("MEDIUM", "Medium"),
            ("LOW", "Low"),
            ("INFORMATIONAL", "Informational"),
        ]
        add("The test found ")
        for i, (key, label) in enumerate(segments):
            add(f"{c[key]} {label}", bold=True,
                color=config.SEVERITY_COUNT_TEXT_COLORS[key])
            if i < len(segments) - 2:
                add(", ")
            elif i == len(segments) - 2:
                add(" and ")
        add(" risk vulnerabilities. These are summarized below.")
        return p

    # ------------------------------------------------------------------ #
    # Base styling
    # ------------------------------------------------------------------ #
    def _setup_base_styles(self):
        for section in self.doc.sections:
            section.page_width = Inches(PAGE_WIDTH_A4_IN)
            section.page_height = Inches(PAGE_HEIGHT_A4_IN)
            section.top_margin = Inches(TOP_BOTTOM_MARGIN_IN)
            section.bottom_margin = Inches(TOP_BOTTOM_MARGIN_IN)
            section.left_margin = Inches(SIDE_MARGIN_IN)
            section.right_margin = Inches(SIDE_MARGIN_IN)

        normal = self.doc.styles["Normal"]
        normal.font.name = config.DEFAULT_FONT
        normal.font.size = Pt(BODY_SIZE)
        rPr = normal.element.get_or_add_rPr()
        rFonts = rPr.find(qn("w:rFonts"))
        if rFonts is None:
            rFonts = OxmlElement("w:rFonts")
            rPr.insert(0, rFonts)
        for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
            rFonts.set(qn(attr), config.DEFAULT_FONT)

        for name in ("Heading 1", "Heading 2", "Heading 3", "Title"):
            try:
                self.doc.styles[name].font.name = config.DEFAULT_FONT
            except KeyError:
                pass

    # ------------------------------------------------------------------ #
    # Generic helpers
    # ------------------------------------------------------------------ #
    def _para(self, text="", *, bold=False, italic=False, size=BODY_SIZE,
              color=None, align=None, space_after=4, space_before=0,
              font=config.DEFAULT_FONT):
        p = self.doc.add_paragraph()
        if align is not None:
            p.alignment = align
        p.paragraph_format.space_after = Pt(space_after)
        p.paragraph_format.space_before = Pt(space_before)
        if text:
            run = p.add_run(text)
            run.bold = bold
            run.italic = italic
            styles._apply_run_font(run, font)
            if size:
                run.font.size = Pt(size)
            if color:
                styles.set_run_color(run, color)
        return p

    def _add_page_break(self):
        p = self.doc.add_paragraph()
        p.paragraph_format.space_after = Pt(0)
        p.add_run().add_break(WD_BREAK.PAGE)

    def _heading(self, text, size, *, in_toc=True, level=1, color=None):
        """A section title.

        in_toc=True uses a real Word Heading style (so it is referenced by the
        Table of Contents field). in_toc=False renders a direct-formatted
        paragraph (bold + coloured) that is excluded from the TOC.
        """
        if in_toc:
            return styles.add_heading_text(self.doc, text, level=level, size=size,
                                           color=color)
        return self._para(text, bold=True, size=size,
                          color=color or config.HEADING_COLOR,
                          space_before=4, space_after=6)

    # ------------------------------------------------------------------ #
    # Table builders
    # ------------------------------------------------------------------ #
    def _kv_table(self, rows, *, col_widths=None, shade_alt=True,
                  total_width=PAGE_WIDTH_IN):
        col_widths = col_widths or [2.0, total_width - 2.0]
        table = self.doc.add_table(rows=0, cols=len(col_widths))
        for i, (label, value) in enumerate(rows):
            row = table.add_row()
            styles.set_cell_text(row.cells[0], label, bold=True, size=BODY_SIZE)
            styles.set_cell_text(row.cells[1], value, size=BODY_SIZE)
            if shade_alt and i % 2 == 1:
                for cell in row.cells:
                    styles.set_cell_shading(cell, config.ALT_ROW_COLOR)
        styles.style_table(table, col_widths=col_widths, total_width=total_width)
        return table

    def _header_row(self, table, headings, header_color=None, size=BODY_SIZE):
        header_color = header_color or config.TABLE_HEADER_COLOR
        cells = table.rows[0].cells
        for i, text in enumerate(headings):
            styles.set_cell_text(cells[i], text, bold=True, color="FFFFFF",
                                 size=size, align=styles.ALIGN_CENTER)
            styles.set_cell_shading(cells[i], header_color)
        styles.set_repeat_table_header(table.rows[0])

    # ------------------------------------------------------------------ #
    # Top-level
    # ------------------------------------------------------------------ #
    def build(self) -> Document:
        self._cover_page()
        self._document_summary()
        self._toc()
        self._executive_summary()
        self._distribution()
        self._mitigation_tracker()
        self._detailed_report()
        self._owasp_mapping()
        self._cwe25()
        self._secure_coding()
        self._risk_matrix()
        self._abbreviations_and_prereqs()
        return self.doc

    # ------------------------------------------------------------------ #
    # 1. Cover page
    # ------------------------------------------------------------------ #
    def _cover_page(self):
        for _ in range(4):
            self._para(space_after=6)

        # New format: "<Asset> Application Security Report For" / organization.
        # type_label is e.g. "Web Application", "Android Application",
        # "API Application", "iOS Application", "Thick Client Application".
        self._para(f"{self.meta.type_label} Security Report For", bold=True,
                   size=22, color=config.HEADING_COLOR,
                   align=WD_ALIGN_PARAGRAPH.LEFT, space_after=2)
        self._para(self.meta.organization or "[Organization name]", bold=True,
                   size=22, color=config.HEADING_COLOR,
                   align=WD_ALIGN_PARAGRAPH.LEFT, space_after=6)
        self._para(_format_long_date(self.meta.report_date), size=9,
                   align=WD_ALIGN_PARAGRAPH.LEFT, space_after=2)

        for _ in range(11):
            self._para(space_after=2)

        confidential_lines = [
            ("CONFIDENTIAL DOCUMENT:", True),
            ("Not to be circulated or reproduced without appropriate authorization", False),
            ("", False),
            ("DISCLAIMER:", True),
            ("Only Audix logo is our property, and all other logos are property of individual owners", False),
            ("This report is a customized report and may not contain the complete details of the audit conducted.", False),
        ]
        for text, bold in confidential_lines:
            self._para(text, bold=bold, size=7.5, align=WD_ALIGN_PARAGRAPH.LEFT,
                       space_after=1)

    # ------------------------------------------------------------------ #
    # 2. Document Summary  (not in TOC)
    # ------------------------------------------------------------------ #
    def _document_summary(self):
        self._add_page_break()
        self._heading("Document Summary", 12, in_toc=False)
        m = self.meta
        rows = [
            ("Document Title", m.document_title),
            ("Name of Organization", m.organization),
            ("Classification", m.classification),
            ("Document Type", "Report"),
            ("Application Name", m.application_name),
            ("Audit Type", m.audit_type),
            (m.target_label, m.audit_target),
            ("Environment", m.environment),
            ("Application Type", m.application_type_value),
            ("Assessment Round", m.assessment_round),
            ("Audit Period", m.audit_period),
        ]
        self._kv_table(rows, col_widths=[2.2, PAGE_WIDTH_IN - 2.2])

        self._para(space_after=6)
        self._heading("Contact Details", 12, in_toc=False)
        cols = _scale([2.0, 2.5, 2.0])
        table = self.doc.add_table(rows=1, cols=3)
        self._header_row(table, ("Name", "Email Id", "Organization Name"))
        # Two default Audix testers, then a blank row for the client (filled in
        # manually). All content centered.
        contact_rows = [
            (n, e, o) for (n, e, o) in config.DEFAULT_CONTACTS
        ] + [("", "", "")]
        for idx, (name, email, org) in enumerate(contact_rows):
            row = table.add_row().cells
            styles.set_cell_text(row[0], name, size=BODY_SIZE,
                                 align=styles.ALIGN_CENTER)
            styles.set_cell_text(row[1], email, size=BODY_SIZE,
                                 align=styles.ALIGN_CENTER)
            styles.set_cell_text(row[2], org, size=BODY_SIZE,
                                 align=styles.ALIGN_CENTER)
            if idx % 2 == 1:
                for cell in row:
                    styles.set_cell_shading(cell, config.ALT_ROW_COLOR)
        styles.style_table(table, col_widths=cols, total_width=sum(cols))

    # ------------------------------------------------------------------ #
    # 3. Table of Contents  (heading not in TOC)
    # ------------------------------------------------------------------ #
    def _toc(self):
        self._add_page_break()
        self._heading("Table of Contents", 14, in_toc=False)
        p = self.doc.add_paragraph()
        run = p.add_run()
        styles._apply_run_font(run)
        fld_begin = OxmlElement("w:fldChar")
        fld_begin.set(qn("w:fldCharType"), "begin")
        instr = OxmlElement("w:instrText")
        instr.set(qn("xml:space"), "preserve")
        instr.text = 'TOC \\o "1-2" \\h \\z \\u'
        fld_sep = OxmlElement("w:fldChar")
        fld_sep.set(qn("w:fldCharType"), "separate")
        t = OxmlElement("w:t")
        t.text = "Right-click and choose 'Update Field' to populate the table of contents."
        fld_end = OxmlElement("w:fldChar")
        fld_end.set(qn("w:fldCharType"), "end")
        for el in (fld_begin, instr, fld_sep, t, fld_end):
            run._r.append(el)

    # ------------------------------------------------------------------ #
    # 4. Executive Summary  (in TOC, 16pt; all content 10pt)
    # ------------------------------------------------------------------ #
    def _executive_summary(self):
        self._add_page_break()
        self._heading("Executive Summary", 16, in_toc=True, level=1)
        m = self.meta
        tester_org = (m.testers[0].organization
                      if m.testers and m.testers[0].organization
                      else "Audix Techno Consulting Solutions Pvt Ltd")
        client = m.organization or "the client"
        app = m.application_name or m.type_label
        asset = config.asset_word(m.report_type)
        box = config.box_type(m.audit_type)

        def sub(text):
            self._para(text, bold=True, size=BODY_SIZE, space_before=8,
                       space_after=3)

        def body(text):
            self._para(text, size=BODY_SIZE, align=styles.ALIGN_JUSTIFY,
                       space_after=4)

        # Introduction
        sub("Introduction")
        intro = (f"{tester_org} has performed a {box} Box Application Penetration "
                 f"Test on the {app} {asset} application belonging to {client}")
        if m.audit_period:
            intro += f" between {m.audit_period}"
        intro += (". This report presents the results of a penetration test that "
                  "was conducted with prior knowledge of the systems, devices "
                  "and/or the applications used.")
        body(intro)

        # Test Team and Scope
        sub("Test Team and Scope")
        body("The team for this test was as follows:")
        if m.analysts:
            t = self.doc.add_table(rows=1, cols=1)
            styles.set_cell_text(t.rows[0].cells[0], "Security Analyst", bold=True,
                                 color="FFFFFF", size=BODY_SIZE,
                                 align=styles.ALIGN_CENTER)
            styles.set_cell_shading(t.rows[0].cells[0], config.TABLE_HEADER_COLOR)
            styles.set_repeat_table_header(t.rows[0])
            for idx, a in enumerate(m.analysts):
                cell = t.add_row().cells[0]
                styles.set_cell_text(cell, a, size=BODY_SIZE,
                                     align=styles.ALIGN_CENTER)
                if idx % 2 == 1:
                    styles.set_cell_shading(cell, config.ALT_ROW_COLOR)
            styles.style_table(t, col_widths=[3.0], total_width=3.0)
        self._para("The scope of this test was as follows:", size=BODY_SIZE,
                   space_before=6, space_after=3)
        self._para(f"{m.target_label}: {m.audit_target}", bold=True,
                   size=BODY_SIZE, space_after=4)

        # Objective
        sub("Objective")
        body(
            f"The objective of this exercise was to assess the {app} {asset} "
            "application's defences against unauthorized attacks and detect "
            "vulnerabilities that may pose a threat to its systems and the "
            "application. The report also aims at providing recommendations and "
            "guidelines against such threats, which help in protecting the "
            "confidentiality and integrity of its systems and the application."
        )
        self._add_count_paragraph()
        body(
            "The \"Detailed Steps\" section in each finding is aimed at helping "
            "application owners to recreate the findings by following the steps "
            "mentioned in the section."
        )
        body(
            "The risk ratings used in this report are explained in the "
            "\"Interpreting Risk Ratings\" section."
        )

        # High-Level Recommendation
        sub("High-Level Recommendation")
        body(
            "It is recommended that an action plan should be created in order to "
            "mitigate all the vulnerabilities found, using the solutions provided "
            f"in this report. {client} should swiftly initiate a structured "
            "program with an objective of eliminating all the reported "
            "vulnerabilities."
        )
        body(
            f"In parallel, {client} should also incorporate the recommended "
            "changes to their system deployment life cycle so as to ensure that "
            "security is addressed in a sustainable and proactive manner rather "
            "than purely addressing the list of vulnerabilities found, as a "
            "one-off exercise."
        )
        body(
            "The instances reported during the assessment are on a sampling basis "
            "and the mitigation recommendations provided must be applied "
            "throughout the application."
        )

    # ------------------------------------------------------------------ #
    # 5. Vulnerability Distribution + Graph  (not in TOC)
    # ------------------------------------------------------------------ #
    def _distribution(self):
        self._add_page_break()
        self._heading("Vulnerability Distribution with Risk", 11, in_toc=False)
        counts = self.severity_counts()

        widths = [PAGE_WIDTH_IN / 5] * 5
        t = self.doc.add_table(rows=2, cols=5)
        for i, sev in enumerate(config.SEVERITY_ORDER):
            head = t.rows[0].cells[i]
            styles.set_cell_text(head, sev.capitalize(), bold=True, color="FFFFFF",
                                 size=BODY_SIZE, align=styles.ALIGN_CENTER)
            styles.set_cell_shading(head, config.DISTRIBUTION_HEADER_COLOR)
            val = t.rows[1].cells[i]
            styles.set_cell_text(val, str(counts[sev]), bold=True, size=BODY_SIZE,
                                 color=styles.text_color_for_severity(sev),
                                 align=styles.ALIGN_CENTER)
            styles.set_cell_shading(val, config.SEVERITY_COLORS[sev])
        styles.style_table(t, col_widths=widths)

        self._para(space_after=6)
        cols = _scale([0.7, 4.3, 1.5])
        t2 = self.doc.add_table(rows=1, cols=3)
        self._header_row(t2, ("Sr. No.", "Vulnerability", "Risk"))
        for idx, f in enumerate(self.findings, start=1):
            row = t2.add_row().cells
            styles.set_cell_text(row[0], str(idx), size=BODY_SIZE,
                                 align=styles.ALIGN_CENTER)
            styles.set_cell_text(row[1], f.name, size=BODY_SIZE)
            styles.set_cell_text(row[2], f.severity, bold=True, size=BODY_SIZE,
                                 color=styles.text_color_for_severity(f.severity),
                                 align=styles.ALIGN_CENTER)
            styles.set_cell_shading(row[2], styles.shade_for_severity(f.severity))
            if idx % 2 == 0:
                styles.set_cell_shading(row[0], config.ALT_ROW_COLOR)
                styles.set_cell_shading(row[1], config.ALT_ROW_COLOR)
        styles.style_table(t2, col_widths=cols)

        self._para(space_after=6)
        self._heading("Vulnerability Graph", 11, in_toc=False)
        self._para("[Vulnerability graph to be added manually]", italic=True,
                   color="7F7F7F", size=BODY_SIZE)

    # ------------------------------------------------------------------ #
    # 6. Mitigation Tracker  (in TOC, 16pt)
    # ------------------------------------------------------------------ #
    def _mitigation_tracker(self):
        self._add_page_break()
        self._heading("Mitigation Tracker", 16, in_toc=True, level=1)
        cols = _scale([3.5, 1.5, 1.5])
        t = self.doc.add_table(rows=1, cols=3)
        self._header_row(t, ("Vulnerability", "Risk", "Status"))
        for idx, f in enumerate(self.findings, start=1):
            row = t.add_row().cells
            styles.set_cell_text(row[0], f.name, size=BODY_SIZE)
            styles.set_cell_text(row[1], f.severity, bold=True, size=BODY_SIZE,
                                 color=styles.text_color_for_severity(f.severity),
                                 align=styles.ALIGN_CENTER)
            styles.set_cell_shading(row[1], styles.shade_for_severity(f.severity))
            styles.set_cell_text(row[2], "OPEN", bold=True, color="FFFFFF",
                                 size=BODY_SIZE, align=styles.ALIGN_CENTER)
            styles.set_cell_shading(row[2], config.STATUS_OPEN_COLOR)
            if idx % 2 == 0:
                styles.set_cell_shading(row[0], config.ALT_ROW_COLOR)
        styles.style_table(t, col_widths=cols)

    # ------------------------------------------------------------------ #
    # 7. Detailed Report  (in TOC; each finding on its own page, name 12pt H2)
    # ------------------------------------------------------------------ #
    def _detailed_report(self):
        self._add_page_break()
        self._heading("Detailed Report", 16, in_toc=True, level=1)
        for idx, f in enumerate(self.findings, start=1):
            if idx > 1:
                self._add_page_break()
            self._heading(f"{idx}. {f.name}", 12, in_toc=True, level=2,
                          color=config.FINDING_TITLE_COLOR)
            self._finding_table(f)

    def _finding_table(self, f: Finding):
        cols = [1.7, PAGE_WIDTH_IN - 1.7]
        t = self.doc.add_table(rows=0, cols=2)
        affected = f.affected or self.meta.audit_target
        owasp_cat = f.owasp_category or config.guess_owasp_category(f.name, f.cwe)
        justify = ("description", "risk", "recommendation")
        for label, attr in FINDING_ROWS:
            row = t.add_row()
            c0, c1 = row.cells[0], row.cells[1]
            styles.set_cell_text(c0, label, bold=True, size=BODY_SIZE,
                                 align=styles.ALIGN_LEFT)
            styles.set_cell_shading(c0, config.ALT_ROW_COLOR)
            if attr == "severity":
                styles.set_cell_text(c1, f.severity, bold=True, size=BODY_SIZE,
                                     color=styles.text_color_for_severity(f.severity),
                                     align=styles.ALIGN_LEFT)
                styles.set_cell_shading(c1, styles.shade_for_severity(f.severity))
            elif attr == "_evidence":
                self._evidence_cell(c1, f)
            elif attr == "_references":
                styles.set_cell_text(
                    c1, "\n".join(f.references) if f.references else "N/A",
                    size=BODY_SIZE, align=styles.ALIGN_LEFT)
            elif attr == "affected":
                styles.set_cell_text(c1, affected, size=BODY_SIZE,
                                     align=styles.ALIGN_LEFT)
            elif attr == "owasp_category":
                styles.set_cell_text(c1, owasp_cat, size=BODY_SIZE,
                                     align=styles.ALIGN_LEFT)
            else:
                value = getattr(f, attr, "") or ""
                styles.set_cell_text(
                    c1, value, size=BODY_SIZE,
                    align=styles.ALIGN_JUSTIFY if attr in justify
                    else styles.ALIGN_LEFT)
        styles.style_table(t, col_widths=cols)

    def _evidence_cell(self, cell, f: Finding):
        cell.text = ""
        if f.images:
            first = True
            for img_path in f.images:
                p = cell.paragraphs[0] if first else cell.add_paragraph()
                first = False
                p.alignment = styles.ALIGN_LEFT
                p.paragraph_format.space_after = Pt(4)
                p.paragraph_format.space_before = Pt(0)
                try:
                    run = p.add_run()
                    run.add_picture(img_path, width=Inches(4.5))
                except Exception:
                    run = p.add_run(f"[Could not embed image: {os.path.basename(img_path)}]")
                    styles._apply_run_font(run)
        else:
            p = cell.paragraphs[0]
            p.alignment = styles.ALIGN_LEFT
            p.paragraph_format.space_after = Pt(0)
            p.paragraph_format.space_before = Pt(0)
            run = p.add_run("Screenshots to be added.")
            run.italic = True
            run.font.size = Pt(BODY_SIZE)
            styles._apply_run_font(run)

    # ------------------------------------------------------------------ #
    # 8. OWASP mapping  (in TOC, 16pt; UNSAFE derived from findings)
    # ------------------------------------------------------------------ #
    def _effective_owasp_categories(self):
        cats = set()
        for f in self.findings:
            cat = f.owasp_category or config.guess_owasp_category(f.name, f.cwe)
            if cat:
                cats.add(self._norm(cat))
        return cats

    @staticmethod
    def _norm(text: str) -> str:
        import re
        return re.sub(r"[^a-z0-9]+", " ", str(text).lower()).strip()

    def _owasp_is_unsafe(self, category: str, finding_cats) -> bool:
        cat_norm = self._norm(category)
        if not cat_norm:
            return False
        for fc in finding_cats:
            if not fc:
                continue
            if fc == cat_norm or fc in cat_norm or cat_norm in fc:
                return True
        return False

    def _owasp_mapping(self):
        owasp = self.static.get("owasp", {}).get(self.meta.report_type)
        if not owasp:
            return
        self._add_page_break()
        self._heading(owasp["label"], 16, in_toc=True, level=1)
        finding_cats = self._effective_owasp_categories()
        cols = _scale([0.7, 4.3, 1.5])
        t = self.doc.add_table(rows=1, cols=3)
        self._header_row(t, ("#", owasp["label"], "Status"))
        for idx, item in enumerate(owasp["items"], start=1):
            row = t.add_row().cells
            styles.set_cell_text(row[0], item["id"], size=BODY_SIZE,
                                 align=styles.ALIGN_CENTER)
            styles.set_cell_text(row[1], item["category"], size=BODY_SIZE)
            status = "UNSAFE" if self._owasp_is_unsafe(item["category"], finding_cats) else "SAFE"
            self._status_cell(row[2], status)
            if idx % 2 == 0:
                styles.set_cell_shading(row[0], config.ALT_ROW_COLOR)
                styles.set_cell_shading(row[1], config.ALT_ROW_COLOR)
        styles.style_table(t, col_widths=cols)

    # ------------------------------------------------------------------ #
    # 9. SANS / CWE Top 25  (in TOC, 16pt; UNSAFE derived; fit single page)
    # ------------------------------------------------------------------ #
    def _finding_cwe_ids(self):
        import re
        ids = set()
        for f in self.findings:
            for m in re.findall(r"cwe[-\s]?(\d+)", f.cwe or "", re.IGNORECASE):
                ids.add(m)
        return ids

    def _cwe25(self):
        cwe25 = self.static.get("cwe25", [])
        if not cwe25:
            return
        self._add_page_break()
        self._heading("SANS / CWE Top 25", 16, in_toc=True, level=1)
        finding_cwes = self._finding_cwe_ids()
        size = BODY_SIZE  # 10pt content per client request
        cols = _scale([0.55, 0.95, 3.7, 1.3])
        t = self.doc.add_table(rows=1, cols=4)
        for i, h in enumerate(("Rank", "ID", "Name", "Status")):
            styles.set_cell_text(t.rows[0].cells[i], h, bold=True, color="FFFFFF",
                                 size=size, align=styles.ALIGN_CENTER)
            styles.set_cell_shading(t.rows[0].cells[i], config.TABLE_HEADER_COLOR)
        styles.set_repeat_table_header(t.rows[0])
        import re
        for i, item in enumerate(cwe25, start=1):
            row = t.add_row().cells
            styles.set_cell_text(row[0], str(item.get("rank", "")), size=size,
                                 align=styles.ALIGN_CENTER)
            styles.set_cell_text(row[1], item.get("id", ""), size=size)
            styles.set_cell_text(row[2], item.get("name", ""), size=size)
            m = re.search(r"(\d+)", item.get("id", ""))
            cid = m.group(1) if m else None
            status = "UNSAFE" if cid and cid in finding_cwes else "SAFE"
            self._status_cell(row[3], status, size=size)
            if i % 2 == 0:
                for c_idx in (0, 1, 2):
                    styles.set_cell_shading(row[c_idx], config.ALT_ROW_COLOR)
        styles.style_table(t, col_widths=cols, cell_padding=(10, 10, 70, 70))

    def _status_cell(self, cell, status: str, size=BODY_SIZE):
        styles.set_cell_text(cell, status, bold=True, color="FFFFFF",
                             size=size, align=styles.ALIGN_CENTER)
        up = status.strip().upper()
        if up == "SAFE":
            styles.set_cell_shading(cell, config.STATUS_SAFE_COLOR)
        elif up == "UNSAFE":
            styles.set_cell_shading(cell, config.STATUS_UNSAFE_COLOR)
        else:
            styles.set_cell_shading(cell, config.STATUS_OPEN_COLOR)

    # ------------------------------------------------------------------ #
    # 10. Secure Coding Guidelines  (in TOC, 16pt; content 11pt)
    # ------------------------------------------------------------------ #
    def _secure_coding(self):
        sc = self.static.get("secure_coding", {})
        guidelines = sc.get("guidelines", [])
        if not guidelines:
            return
        self._add_page_break()
        self._heading("Secure Coding Guidelines", 16, in_toc=True, level=1)
        if sc.get("intro"):
            self._para(sc["intro"], size=11, align=styles.ALIGN_JUSTIFY,
                       space_after=6)
        # quick numbered list of the 22 titles
        for i, g in enumerate(guidelines, start=1):
            self._para(f"{i}. {g.get('title', '')}", size=11, space_after=1)
        self._para(space_after=4)
        # detailed title + description pairs
        for i, g in enumerate(guidelines, start=1):
            self._para(f"{i}. {g.get('title', '')}", bold=True, size=11,
                       space_before=6, space_after=2)
            if g.get("description"):
                self._para(g["description"], size=11, align=styles.ALIGN_JUSTIFY,
                           space_after=2)

    # ------------------------------------------------------------------ #
    # 11. Interpreting Risk Ratings  (in TOC, 16pt; merged matrix table)
    # ------------------------------------------------------------------ #
    def _risk_matrix(self):
        rm = self.static.get("risk_matrix", {}) or {}
        self._add_page_break()
        self._heading("Interpreting Risk Ratings", 16, in_toc=True, level=1)

        paragraphs = rm.get("paragraphs", [])
        # paragraphs[0:5] precede the table; the rest follow it.
        before = paragraphs[:5]
        after = paragraphs[5:]
        for para in before:
            self._para(para, size=BODY_SIZE, align=styles.ALIGN_JUSTIFY,
                       space_after=3)

        self._build_risk_matrix_table()

        for para in after:
            is_sub = para.strip() in ("Impact", "Ease of Exploitation")
            self._para(para, bold=is_sub, size=BODY_SIZE,
                       align=styles.ALIGN_LEFT if is_sub else styles.ALIGN_JUSTIFY,
                       space_before=6 if is_sub else 0, space_after=3)

    def _build_risk_matrix_table(self):
        # 8 rows x 5 cols with merged headers, matching the sample report.
        ease = ["Easy", "Moderate", "Difficult", "Easy", "Moderate", "Difficult"]
        impact = [
            ["Critical", "High", "Medium"],
            ["High", "Medium", "Low"],
            ["Medium", "Medium", "Low"],
            ["Medium", "Medium", "Low"],
            ["Medium", "Low", "Low"],
            ["Low", "Low", "Low"],
        ]
        widths = [1.5, 1.3, PAGE_WIDTH_IN - 1.5 - 1.3]
        col2 = widths[2] / 3
        col_widths = [widths[0], widths[1], col2, col2, col2]

        t = self.doc.add_table(rows=8, cols=5)

        def cell(r, c):
            return t.cell(r, c)

        # Merges
        c_access = cell(0, 0).merge(cell(1, 0))           # Level of Access Required
        c_ease = cell(0, 1).merge(cell(1, 1))             # Ease of Exploitation
        c_impact = cell(0, 2).merge(cell(0, 4))           # Impact (spans 3 cols)
        c_no_phys = cell(2, 0).merge(cell(4, 0))          # No Physical Access Required
        c_phys = cell(5, 0).merge(cell(7, 0))             # Physical Access Required

        styles.set_cell_text(c_access, "Level of Access Required", bold=True,
                             color="FFFFFF", size=BODY_SIZE, align=styles.ALIGN_CENTER)
        styles.set_cell_shading(c_access, config.TABLE_HEADER_COLOR)
        styles.set_cell_text(c_ease, "Ease of Exploitation", bold=True,
                             color="FFFFFF", size=BODY_SIZE, align=styles.ALIGN_CENTER)
        styles.set_cell_shading(c_ease, config.TABLE_HEADER_COLOR)
        styles.set_cell_text(c_impact, "Impact", bold=True, color="FFFFFF",
                             size=BODY_SIZE, align=styles.ALIGN_CENTER)
        styles.set_cell_shading(c_impact, config.TABLE_HEADER_COLOR)

        # Row 1 sub-headers (High / Medium / Low)
        for ci, label in zip((2, 3, 4), ("High", "Medium", "Low")):
            sc = cell(1, ci)
            styles.set_cell_text(sc, label, bold=True, color="FFFFFF",
                                 size=BODY_SIZE, align=styles.ALIGN_CENTER)
            styles.set_cell_shading(sc, config.TABLE_HEADER_COLOR)

        styles.set_cell_text(c_no_phys, "No Physical Access Required", bold=True,
                             size=BODY_SIZE, align=styles.ALIGN_CENTER)
        styles.set_cell_text(c_phys, "Physical Access Required", bold=True,
                             size=BODY_SIZE, align=styles.ALIGN_CENTER)

        # Body cells
        for i in range(6):
            r = i + 2
            styles.set_cell_text(cell(r, 1), ease[i], size=BODY_SIZE,
                                 align=styles.ALIGN_CENTER)
            for j in range(3):
                styles.set_cell_text(cell(r, 2 + j), impact[i][j], size=BODY_SIZE,
                                     align=styles.ALIGN_CENTER)

        styles.style_table(t, col_widths=col_widths)

    # ------------------------------------------------------------------ #
    # 12. Abbreviations + Application Pre-requisites  (in TOC, 16pt)
    # ------------------------------------------------------------------ #
    def _abbreviations_and_prereqs(self):
        self._add_page_break()
        self._heading("Abbreviations", 16, in_toc=True, level=1)
        abbreviations = self.static.get("abbreviations", [])
        if abbreviations:
            cols = [1.8, PAGE_WIDTH_IN - 1.8]
            t = self.doc.add_table(rows=1, cols=2)
            self._header_row(t, ("Term", "Definition"))
            for idx, item in enumerate(abbreviations, start=1):
                row = t.add_row().cells
                styles.set_cell_text(row[0], item.get("term", ""), bold=True,
                                     size=BODY_SIZE)
                styles.set_cell_text(row[1], item.get("definition", ""),
                                     size=BODY_SIZE, align=styles.ALIGN_JUSTIFY)
                if idx % 2 == 0:
                    for cell in row:
                        styles.set_cell_shading(cell, config.ALT_ROW_COLOR)
            styles.style_table(t, col_widths=cols)

        self._para(space_after=8)
        self._heading("Application Pre-requisites", 16, in_toc=True, level=1)
        m = self.meta
        rows = [
            ("Name of the application", m.application_name or m.type_label),
            ("Number of privilege levels", m.login_details or "N/A"),
            ("About the application", m.app_description or "N/A"),
        ]
        self._kv_table(rows, col_widths=[2.2, PAGE_WIDTH_IN - 2.2])
