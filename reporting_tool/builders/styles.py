"""Low-level python-docx styling helpers (shading, borders, fonts, cells)."""
from __future__ import annotations

from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

from .. import config

# 1 inch == 1440 twips (twentieths of a point) for w:tblW
TWIPS_PER_INCH = 1440


# --------------------------------------------------------------------------- #
# Cell-level helpers
# --------------------------------------------------------------------------- #
def set_cell_shading(cell, hex_fill: str):
    """Apply a solid background fill (hex without '#') to a table cell."""
    tcPr = cell._tc.get_or_add_tcPr()
    for existing in tcPr.findall(qn("w:shd")):
        tcPr.remove(existing)
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tcPr.append(shd)


def set_run_color(run, hex_color: str):
    run.font.color.rgb = RGBColor.from_string(hex_color)


def _apply_run_font(run, font_name: str = config.DEFAULT_FONT,
                    east_asia: bool = True):
    """Set both ASCII and East Asian font names so Word respects the choice."""
    run.font.name = font_name
    if east_asia:
        rPr = run._r.get_or_add_rPr()
        rFonts = rPr.find(qn("w:rFonts"))
        if rFonts is None:
            rFonts = OxmlElement("w:rFonts")
            rPr.insert(0, rFonts)
        rFonts.set(qn("w:ascii"), font_name)
        rFonts.set(qn("w:hAnsi"), font_name)
        rFonts.set(qn("w:cs"), font_name)
        rFonts.set(qn("w:eastAsia"), font_name)


def set_cell_text(cell, text, *, bold=False, color=None, size=10,
                  align=None, font=config.DEFAULT_FONT, italic=False,
                  line_spacing=None):
    """Replace a cell's content with text. Multi-line splits into paragraphs.

    Paragraph space-before/after are forced to 0 so table content aligns tightly.
    """
    cell.text = ""
    # Drop the stray empty run/paragraph left by ``cell.text = ""`` so every
    # run we add carries an explicit font size.
    for extra in list(cell.paragraphs):
        extra._p.getparent().remove(extra._p)
    lines = str(text).split("\n") if text is not None else [""]
    first = True
    for line in lines:
        p = cell.add_paragraph()
        first = False
        if align is not None:
            p.alignment = align
        pf = p.paragraph_format
        pf.space_before = Pt(0)
        pf.space_after = Pt(0)
        if line_spacing is not None:
            pf.line_spacing = line_spacing
        run = p.add_run(line)
        run.bold = bold
        run.italic = italic
        _apply_run_font(run, font)
        if size:
            run.font.size = Pt(size)
        if color:
            set_run_color(run, color)
    set_cell_vertical_center(cell)
    return cell


def set_cell_vertical_center(cell):
    cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER


def set_cell_margins(cell, top=80, bottom=80, left=110, right=110):
    """Set cell padding in twips."""
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = tcPr.find(qn("w:tcMar"))
    if tcMar is None:
        tcMar = OxmlElement("w:tcMar")
        tcPr.append(tcMar)
    for side, value in (("top", top), ("left", left),
                        ("bottom", bottom), ("right", right)):
        el = tcMar.find(qn(f"w:{side}"))
        if el is None:
            el = OxmlElement(f"w:{side}")
            tcMar.append(el)
        el.set(qn("w:w"), str(value))
        el.set(qn("w:type"), "dxa")


# --------------------------------------------------------------------------- #
# Table-level helpers
# --------------------------------------------------------------------------- #
def set_table_borders(table, color="7F7F7F", sz="6"):
    """Single-line borders on all sides + insideH/insideV."""
    tbl = table._tbl
    tblPr = tbl.tblPr
    borders = tblPr.find(qn("w:tblBorders"))
    if borders is None:
        borders = OxmlElement("w:tblBorders")
        tblPr.append(borders)
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = borders.find(qn(f"w:{edge}"))
        if el is None:
            el = OxmlElement(f"w:{edge}")
            borders.append(el)
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), sz)
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), color)


def set_table_layout_fixed(table):
    tbl = table._tbl
    tblPr = tbl.tblPr
    layout = tblPr.find(qn("w:tblLayout"))
    if layout is None:
        layout = OxmlElement("w:tblLayout")
        tblPr.append(layout)
    layout.set(qn("w:type"), "fixed")


def set_table_total_width(table, total_inches: float):
    tbl = table._tbl
    tblPr = tbl.tblPr
    tblW = tblPr.find(qn("w:tblW"))
    if tblW is None:
        tblW = OxmlElement("w:tblW")
        tblPr.append(tblW)
    tblW.set(qn("w:w"), str(int(total_inches * TWIPS_PER_INCH)))
    tblW.set(qn("w:type"), "dxa")


def set_column_widths(table, widths_inches):
    """Apply explicit widths cell-by-cell (Word respects these reliably)."""
    grid = table._tbl.find(qn("w:tblGrid"))
    if grid is not None:
        for el in list(grid):
            grid.remove(el)
        for w in widths_inches:
            gc = OxmlElement("w:gridCol")
            gc.set(qn("w:w"), str(int(w * TWIPS_PER_INCH)))
            grid.append(gc)
    for row in table.rows:
        for i, cell in enumerate(row.cells):
            if i < len(widths_inches):
                cell.width = Inches(widths_inches[i])


def style_table(table, *, col_widths=None, total_width=None,
                alignment=WD_TABLE_ALIGNMENT.CENTER, padding=True,
                cell_padding=(40, 40, 110, 110)):
    """One-shot configurator: fixed layout + total width + column widths +
    horizontal alignment + borders + standard cell padding.

    If ``total_width`` is not given it defaults to the sum of ``col_widths``
    (or 6.5 in. when no widths are supplied).

    cell_padding is (top, bottom, left, right) in twips.
    """
    if total_width is None:
        total_width = sum(col_widths) if col_widths else 6.5
    table.autofit = False
    table.alignment = alignment
    set_table_layout_fixed(table)
    set_table_total_width(table, total_width)
    if col_widths:
        set_column_widths(table, col_widths)
    set_table_borders(table)
    if padding:
        top, bottom, left, right = cell_padding
        for row in table.rows:
            for cell in row.cells:
                set_cell_margins(cell, top=top, bottom=bottom,
                                 left=left, right=right)


def set_repeat_table_header(row):
    trPr = row._tr.get_or_add_trPr()
    tblHeader = OxmlElement("w:tblHeader")
    tblHeader.set(qn("w:val"), "true")
    trPr.append(tblHeader)


def add_heading_text(doc, text, level=1, size=None, color=None):
    h = doc.add_heading(level=level)
    h.alignment = WD_ALIGN_PARAGRAPH.LEFT
    h.paragraph_format.space_before = Pt(4)
    h.paragraph_format.space_after = Pt(6)
    run = h.add_run(text)
    set_run_color(run, color or config.HEADING_COLOR)
    _apply_run_font(run, config.DEFAULT_FONT)
    if size is not None:
        run.font.size = Pt(size)
    elif level == 1:
        run.font.size = Pt(16)
    elif level == 2:
        run.font.size = Pt(13)
    return h


def shade_for_severity(severity: str) -> str:
    return config.SEVERITY_COLORS.get(config.normalize_severity(severity), "FFFFFF")


def text_color_for_severity(severity: str) -> str:
    return config.SEVERITY_TEXT_COLORS.get(config.normalize_severity(severity), "000000")


ALIGN_CENTER = WD_ALIGN_PARAGRAPH.CENTER
ALIGN_LEFT = WD_ALIGN_PARAGRAPH.LEFT
ALIGN_JUSTIFY = WD_ALIGN_PARAGRAPH.JUSTIFY
