"""
report_generator.py - PDF Report Generation

This module takes the raw audit report text produced by llm_engine.py and
renders it into a polished, professional PDF document using ReportLab.

Document Structure:
    Page 1  — Title Page     (cover with metadata and confidentiality notice)
    Page 2+ — Section 1      (Executive Summary)
    Page N+ — Section 2      (Technical Scoring Table)
    Page N+ — Section 3      (Detailed Findings)
    Page N+ — Section 4      (Recommendations)
    Footer  — Page numbers, report ID, and classification on every page

Separation of Concerns:
- Handles ONLY document rendering and layout.
- No file parsing, no LLM calls, no GUI interactions.

Dependencies:
    pip install reportlab
"""

import logging
import os
import re
from datetime import datetime
from typing import Optional

# ReportLab imports
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm, mm
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    HRFlowable,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    NextPageTemplate,
    PageBreak,
    KeepTogether,
)
from reportlab.platypus.flowables import Flowable

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Design Tokens — edit here to restyle the entire report
# ---------------------------------------------------------------------------

# Brand / colour palette
COLOR_PRIMARY    = colors.HexColor("#1A2B4A")   # Deep navy  — headings, title bg
COLOR_SECONDARY  = colors.HexColor("#2E6DA4")   # Steel blue — section headers
COLOR_ACCENT     = colors.HexColor("#E8F0F9")   # Light blue — table header bg
COLOR_CRITICAL   = colors.HexColor("#C0392B")   # Red        — Critical severity
COLOR_HIGH       = colors.HexColor("#E67E22")   # Amber      — High severity
COLOR_SUCCESS    = colors.HexColor("#1E8449")   # Green      — OK states
COLOR_RULE       = colors.HexColor("#BDC3C7")   # Light grey — divider lines
COLOR_WHITE      = colors.white
COLOR_BLACK      = colors.HexColor("#1C1C1C")
COLOR_LIGHT_GREY = colors.HexColor("#F4F6F8")
COLOR_MID_GREY   = colors.HexColor("#7F8C8D")

# Page geometry
PAGE_WIDTH,  PAGE_HEIGHT = A4        # 210 × 297 mm
MARGIN_LEFT  = 2.2 * cm
MARGIN_RIGHT = 2.2 * cm
MARGIN_TOP   = 2.5 * cm
MARGIN_BOTTOM= 2.0 * cm

# Report metadata
REPORT_TITLE       = "Secure Local AI Audit Report"
REPORT_SUBTITLE    = "Automated Vulnerability Analysis — Confidential"
REPORT_VERSION     = "1.0"
CLASSIFICATION     = "CONFIDENTIAL — FOR AUTHORISED USE ONLY"


# ===========================================================================
# Paragraph Style Factory
# ===========================================================================

def _build_styles() -> dict:
    """Builds and returns all custom ParagraphStyle objects used in the report."""
    base = getSampleStyleSheet()

    styles = {}

    # ── Body text ──────────────────────────────────────────────────────────
    styles["body"] = ParagraphStyle(
        "body",
        parent=base["Normal"],
        fontName="Helvetica",
        fontSize=9.5,
        leading=15,
        textColor=COLOR_BLACK,
        alignment=TA_JUSTIFY,
    )

    # ── Section heading (H1) ───────────────────────────────────────────────
    styles["section_heading"] = ParagraphStyle(
        "section_heading",
        parent=base["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=14,
        leading=20,
        textColor=COLOR_WHITE,
        backColor=COLOR_PRIMARY,
        spaceBefore=14,
        spaceAfter=8,
        leftIndent=-MARGIN_LEFT + 0.5 * cm,
        rightIndent=-MARGIN_RIGHT + 0.5 * cm,
        borderPad=(4, 10, 6, 10),     # top, right, bottom, left
    )

    # ── Sub-heading (H2) ───────────────────────────────────────────────────
    styles["subheading"] = ParagraphStyle(
        "subheading",
        parent=base["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=11,
        leading=16,
        textColor=COLOR_SECONDARY,
        spaceBefore=10,
        spaceAfter=4,
    )

    # ── Finding label (e.g. "3.1  [CRITICAL] SQL Injection") ───────────────
    styles["finding_title"] = ParagraphStyle(
        "finding_title",
        parent=base["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=10.5,
        leading=15,
        textColor=COLOR_PRIMARY,
        spaceBefore=12,
        spaceAfter=3,
        borderPad=(3, 0, 3, 0),
    )

    # ── Field label inside a finding (e.g. "Description :") ───────────────
    styles["field_label"] = ParagraphStyle(
        "field_label",
        parent=base["Normal"],
        fontName="Helvetica-Bold",
        fontSize=9,
        leading=13,
        textColor=COLOR_SECONDARY,
    )

    # ── Field value inside a finding ───────────────────────────────────────
    styles["field_value"] = ParagraphStyle(
        "field_value",
        parent=base["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=14,
        textColor=COLOR_BLACK,
        leftIndent=10,
        alignment=TA_JUSTIFY,
    )

    # ── Recommendation item ────────────────────────────────────────────────
    styles["rec_item"] = ParagraphStyle(
        "rec_item",
        parent=base["Normal"],
        fontName="Helvetica",
        fontSize=9.5,
        leading=15,
        textColor=COLOR_BLACK,
        leftIndent=12,
        spaceAfter=4,
        alignment=TA_JUSTIFY,
    )

    # ── Caption / small note ───────────────────────────────────────────────
    styles["caption"] = ParagraphStyle(
        "caption",
        parent=base["Normal"],
        fontName="Helvetica-Oblique",
        fontSize=8,
        leading=11,
        textColor=COLOR_MID_GREY,
        alignment=TA_CENTER,
    )

    # ── Table cell (body) ──────────────────────────────────────────────────
    styles["table_cell"] = ParagraphStyle(
        "table_cell",
        parent=base["Normal"],
        fontName="Helvetica",
        fontSize=8.5,
        leading=12,
        textColor=COLOR_BLACK,
    )

    # ── Table header cell ──────────────────────────────────────────────────
    styles["table_header"] = ParagraphStyle(
        "table_header",
        parent=base["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8.5,
        leading=12,
        textColor=COLOR_WHITE,
    )

    return styles


# ===========================================================================
# Custom Flowable — Severity Badge
# ===========================================================================

class SeverityBadge(Flowable):
    """
    A small coloured inline badge showing the severity level (e.g. ■ CRITICAL).
    Rendered as a filled rectangle with white text.
    """
    BADGE_COLORS = {
        "critical": COLOR_CRITICAL,
        "high":     COLOR_HIGH,
    }
    WIDTH  = 65
    HEIGHT = 13

    def __init__(self, severity: str):
        super().__init__()
        self.severity = severity.strip().upper()
        self.bg_color = self.BADGE_COLORS.get(severity.strip().lower(), COLOR_MID_GREY)
        self.width  = self.WIDTH
        self.height = self.HEIGHT

    def draw(self):
        self.canv.saveState()
        self.canv.setFillColor(self.bg_color)
        self.canv.roundRect(0, 0, self.WIDTH, self.HEIGHT, 3, fill=1, stroke=0)
        self.canv.setFillColor(COLOR_WHITE)
        self.canv.setFont("Helvetica-Bold", 7.5)
        self.canv.drawCentredString(self.WIDTH / 2, 3, self.severity)
        self.canv.restoreState()


# ===========================================================================
# Page Templates — Title Page + Body Pages
# ===========================================================================

def _make_title_page_template(doc) -> PageTemplate:
    """Full-bleed title page: no header/footer, centred layout."""
    frame = Frame(
        MARGIN_LEFT, MARGIN_BOTTOM,
        PAGE_WIDTH - MARGIN_LEFT - MARGIN_RIGHT,
        PAGE_HEIGHT - MARGIN_TOP - MARGIN_BOTTOM,
        id="title_frame",
    )
    return PageTemplate(id="TitlePage", frames=[frame], onPage=lambda c, d: None)


def _make_body_page_template(doc, report_id: str, generated_at: str) -> PageTemplate:
    """Standard body page: header line + footer with page number and classification."""

    def _draw_page(canvas, document):
        canvas.saveState()
        w = PAGE_WIDTH

        # ── Top rule ──────────────────────────────────────────────────────
        canvas.setStrokeColor(COLOR_PRIMARY)
        canvas.setLineWidth(1.5)
        canvas.line(MARGIN_LEFT, PAGE_HEIGHT - 1.4 * cm,
                    w - MARGIN_RIGHT, PAGE_HEIGHT - 1.4 * cm)

        # ── Header: report title (left) + report ID (right) ──────────────
        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(COLOR_PRIMARY)
        canvas.drawString(MARGIN_LEFT, PAGE_HEIGHT - 1.2 * cm, REPORT_TITLE)

        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(COLOR_MID_GREY)
        canvas.drawRightString(w - MARGIN_RIGHT, PAGE_HEIGHT - 1.2 * cm,
                               f"Report ID: {report_id}")

        # ── Bottom rule ───────────────────────────────────────────────────
        canvas.setStrokeColor(COLOR_RULE)
        canvas.setLineWidth(0.5)
        canvas.line(MARGIN_LEFT, 1.5 * cm, w - MARGIN_RIGHT, 1.5 * cm)

        # ── Footer: classification (left) + date (centre) + page (right) ─
        canvas.setFont("Helvetica-Bold", 7)
        canvas.setFillColor(COLOR_CRITICAL)
        canvas.drawString(MARGIN_LEFT, 1.0 * cm, f"● {CLASSIFICATION}")

        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(COLOR_MID_GREY)
        canvas.drawCentredString(w / 2, 1.0 * cm, f"Report Date: {generated_at}")

        canvas.drawRightString(w - MARGIN_RIGHT, 1.0 * cm,
                               f"Page {document.page}")

        canvas.restoreState()

    frame = Frame(
        MARGIN_LEFT,
        MARGIN_BOTTOM + 0.8 * cm,
        PAGE_WIDTH - MARGIN_LEFT - MARGIN_RIGHT,
        PAGE_HEIGHT - MARGIN_TOP - MARGIN_BOTTOM - 0.8 * cm,
        id="body_frame",
    )
    return PageTemplate(id="BodyPage", frames=[frame], onPage=_draw_page)


# ===========================================================================
# Section Builders
# ===========================================================================

def _build_title_page(styles: dict, generated_at: str, report_id: str) -> list:
    """Builds the flowables for the cover/title page."""
    story = []

    # ── Top spacer to push content to vertical centre ─────────────────────
    story.append(Spacer(1, 5.5 * cm))

    # ── Decorative top bar (drawn as a wide coloured paragraph) ──────────
    story.append(
        Paragraph(
            f'<font color="white"><b>{REPORT_TITLE}</b></font>',
            ParagraphStyle(
                "title_main",
                fontName="Helvetica-Bold",
                fontSize=22,
                leading=30,
                textColor=COLOR_WHITE,
                backColor=COLOR_PRIMARY,
                alignment=TA_CENTER,
                borderPad=(18, 20, 18, 20),
            ),
        )
    )
    story.append(Spacer(1, 0.3 * cm))

    # ── Subtitle ──────────────────────────────────────────────────────────
    story.append(
        Paragraph(
            REPORT_SUBTITLE,
            ParagraphStyle(
                "title_sub",
                fontName="Helvetica-Bold",
                fontSize=11,
                leading=16,
                textColor=COLOR_WHITE,
                backColor=COLOR_SECONDARY,
                alignment=TA_CENTER,
                borderPad=(8, 20, 8, 20),
            ),
        )
    )

    story.append(Spacer(1, 1.8 * cm))

    # ── Metadata table ────────────────────────────────────────────────────
    meta_data = [
        ["Generated On",   generated_at],
        ["Report Version", REPORT_VERSION],
        ["Report ID",      report_id],
        ["Classification", CLASSIFICATION],
        ["Prepared By",    "Secure Local AI Auditor — Offline Mode"],
    ]

    meta_table = Table(
        [[Paragraph(f"<b>{k}</b>", styles["table_cell"]),
          Paragraph(v, styles["table_cell"])] for k, v in meta_data],
        colWidths=[5 * cm, 11 * cm],
    )
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), COLOR_ACCENT),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [COLOR_LIGHT_GREY, COLOR_WHITE]),
        ("GRID",       (0, 0), (-1, -1), 0.4, COLOR_RULE),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING",  (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("TEXTCOLOR", (0, 0), (0, -1), COLOR_PRIMARY),
    ]))

    story.append(meta_table)
    story.append(Spacer(1, 2 * cm))

    # --- Title page Org context (if any) ---
    story.append(
        Paragraph(
            "OFFLINE SECURITY ASSESSMENT DASHBOARD",
            ParagraphStyle("tagline", fontName="Helvetica-Bold", fontSize=10, textColor=COLOR_SECONDARY, alignment=TA_CENTER)
        )
    )

    story.append(Spacer(1, 2 * cm))

    # ── Confidentiality notice ────────────────────────────────────────────
    notice = (
        "CONFIDENTIAL: This report contains sensitive security findings discovered via "
        "local AI analysis. It is intended solely for the organisation specified above. "
        "All data processed remained local – no external API calls were made."
    )
    story.append(
        Paragraph(
            notice,
            ParagraphStyle(
                "notice",
                fontName="Helvetica-Oblique",
                fontSize=8.5,
                leading=13,
                textColor=COLOR_MID_GREY,
                alignment=TA_CENTER,
                borderPad=(10, 20, 10, 20),
                backColor=COLOR_LIGHT_GREY,
            ),
        )
    )

    story.append(PageBreak())
    return story


def _section_header(title: str, styles: dict) -> list:
    """Returns a coloured section header + hairline rule."""
    return [
        Paragraph(f"  {title}", styles["section_heading"]),
        Spacer(1, 0.2 * cm),
    ]


def _build_summary_box(text: str, styles: dict) -> list:
    """Builds the severity breakdown summary section."""
    crit_count = len(re.findall(r"\[CRITICAL\]", text, re.I))
    high_count = len(re.findall(r"\[HIGH\]", text, re.I))

    data = [
        [Paragraph(f"<b>CRITICAL FINDINGS:</b>", styles["body"]), Paragraph(str(crit_count), styles["body"])],
        [Paragraph(f"<b>HIGH FINDINGS:</b>", styles["body"]), Paragraph(str(high_count), styles["body"])]
    ]

    tbl = Table(data, colWidths=[6 * cm, 2 * cm])
    tbl.setStyle(TableStyle([
        ('TEXTCOLOR', (1, 0), (1, 0), COLOR_CRITICAL),
        ('TEXTCOLOR', (1, 1), (1, 1), COLOR_HIGH),
        ('FONTNAME', (1,0), (1,1), 'Helvetica-Bold'),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('GRID', (0,0), (-1,-1), 0.5, COLOR_RULE),
    ]))

    return [
        Paragraph("<b>FINDINGS SEVERITY BREAKDOWN</b>", styles["subheading"]),
        tbl,
        Spacer(1, 0.5 * cm)
    ]

def _build_executive_summary(text: str, styles: dict) -> list:
    """
    Parses the Executive Summary block out of the LLM report text and
    renders it as styled paragraphs.
    """
    story = _section_header("SECTION 1 — EXECUTIVE SUMMARY", styles)

    # Insert severity breakdown summary
    story.extend(_build_summary_box(text, styles))

    story.append(Paragraph("<b>Overview</b>", styles["subheading"]))

    paragraphs = _extract_section(text, "SECTION 1", "SECTION 2")
    if not paragraphs:
        story.append(Paragraph("No executive summary was produced.", styles["body"]))
        return story

    for para in paragraphs:
        if para.strip():
            story.append(Paragraph(para.strip(), styles["body"]))
            story.append(Spacer(1, 0.25 * cm))

    return story


def _build_scoring_table(text: str, styles: dict) -> list:
    """
    Parses the Technical Scoring Table block and renders it as a ReportLab Table
    with alternating row colours and severity-coloured cells.
    """
    story = _section_header("SECTION 2 — TECHNICAL SCORING TABLE", styles)

    raw_section = _extract_section(text, "SECTION 2", "SECTION 3")
    table_rows  = _parse_markdown_table(raw_section)

    if len(table_rows) < 2:
        # Fallback: render the raw text as body paragraphs
        story.append(
            Paragraph("Could not parse scoring table from report.", styles["body"])
        )
        for line in raw_section:
            if line.strip():
                story.append(Paragraph(line.strip(), styles["body"]))
        return story

    # ── Table header row ──────────────────────────────────────────────────
    header_row  = table_rows[0]
    data_rows   = table_rows[1:]

    col_count   = len(header_row)
    # Distribute column widths sensibly (Updated for #, Name, Severity, CVSS, Risk Score, Status)
    if col_count == 6:
        col_widths = [1.0 * cm, 7.0 * cm, 2.2 * cm, 2.2 * cm, 2.5 * cm, 1.8 * cm]
    else:
        col_widths = [PAGE_WIDTH / col_count] * col_count

    def _styled_cell(val: str, is_header: bool = False) -> Paragraph:
        style = styles["table_header"] if is_header else styles["table_cell"]
        return Paragraph(val, style)

    rendered = [[_styled_cell(c, True) for c in header_row]]
    for row in data_rows:
        rendered.append([_styled_cell(c) for c in row])

    tbl = Table(rendered, colWidths=col_widths, repeatRows=1)

    # Build conditional severity row colours
    row_bg_commands = []
    for i, row in enumerate(data_rows, start=1):
        if len(row) >= 3:
            sev = row[2].strip().lower() if len(row) > 2 else ""
            if "critical" in sev:
                row_bg_commands.append(
                    ("BACKGROUND", (2, i), (2, i), COLOR_CRITICAL)
                )
                row_bg_commands.append(
                    ("TEXTCOLOR",  (2, i), (2, i), COLOR_WHITE)
                )
            elif "high" in sev:
                row_bg_commands.append(
                    ("BACKGROUND", (2, i), (2, i), COLOR_HIGH)
                )
                row_bg_commands.append(
                    ("TEXTCOLOR",  (2, i), (2, i), COLOR_WHITE)
                )

    tbl.setStyle(TableStyle([
        # Header
        ("BACKGROUND",    (0, 0), (-1, 0), COLOR_PRIMARY),
        ("TEXTCOLOR",     (0, 0), (-1, 0), COLOR_WHITE),
        ("FONTNAME",      (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",      (0, 0), (-1, 0), 8.5),
        # Alternating rows
        ("ROWBACKGROUNDS",(0, 1), (-1, -1), [COLOR_WHITE, COLOR_LIGHT_GREY]),
        # Grid
        ("GRID",          (0, 0), (-1, -1), 0.4, COLOR_RULE),
        ("TOPPADDING",    (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING",   (0, 0), (-1, -1), 6),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 6),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        *row_bg_commands,
    ]))

    story.append(tbl)
    story.append(Spacer(1, 0.5 * cm))
    return story


def _build_detailed_findings(text: str, styles: dict) -> list:
    """
    Parses Section 3 and renders each finding as a labelled block.
    """
    story = _section_header("SECTION 3 — DETAILED FINDINGS", styles)

    raw_lines = _extract_section(text, "SECTION 3", "SECTION 4")
    if not raw_lines:
        story.append(Paragraph("No detailed findings were produced.", styles["body"]))
        return story

    current_block: list = []

    for line in raw_lines:
        stripped = line.strip()
        if not stripped:
            if current_block:
                story.append(Spacer(1, 0.1 * cm))
            continue

        # Finding sub-heading pattern: "3.N  [SEVERITY] Title"
        if re.match(r"^3\.\d+\s+\[", stripped):
            if current_block:
                story.extend(current_block)
                current_block = []
            story.append(
                HRFlowable(width="100%", thickness=0.5, color=COLOR_RULE,
                           spaceAfter=4, spaceBefore=10)
            )
            story.append(Paragraph(stripped, styles["finding_title"]))
            story.append(Spacer(1, 0.15 * cm))

        # Field label lines: "Description  :"
        elif re.match(r"^[A-Za-z ]+\s*:", stripped) and len(stripped.split(":")[0]) < 30:
            parts   = stripped.split(":", 1)
            label   = parts[0].strip()
            value   = parts[1].strip() if len(parts) > 1 else ""
            current_block.append(
                Paragraph(f"<b>{label}</b>", styles["field_label"])
            )
            if value:
                current_block.append(
                    Paragraph(value, styles["field_value"])
                )
            current_block.append(Spacer(1, 0.12 * cm))

        # Plain body text inside a finding
        else:
            current_block.append(Paragraph(stripped, styles["field_value"]))

    if current_block:
        story.extend(current_block)

    return story


def _build_recommendations(text: str, styles: dict) -> list:
    """
    Parses Section 4 and renders each recommendation as a numbered, indented block.
    """
    story = _section_header("SECTION 4 — RECOMMENDATIONS", styles)

    raw_lines = _extract_section(text, "SECTION 4", end_marker=None)
    if not raw_lines:
        story.append(Paragraph("No recommendations were produced.", styles["body"]))
        return story

    numbered_pattern = re.compile(r"^\d+[\.\)]\s+")

    for line in raw_lines:
        stripped = line.strip()
        if not stripped:
            story.append(Spacer(1, 0.1 * cm))
            continue

        if numbered_pattern.match(stripped):
            # Render numbered items with slight indent and a bullet colour
            story.append(
                Paragraph(f'<font color="{COLOR_SECONDARY.hexval()}">◆</font>  {stripped}',
                          styles["rec_item"])
            )
        elif stripped.startswith(("•", "-", "*")):
            story.append(
                Paragraph(f"    {stripped}", styles["rec_item"])
            )
        elif ": " in stripped and len(stripped.split(":")[0]) < 40:
            # Key: Value sub-lines (e.g., "Quick-Win vs Long-Term: Quick-Win")
            parts = stripped.split(":", 1)
            story.append(
                Paragraph(
                    f'<b>{parts[0].strip()}</b>: {parts[1].strip()}',
                    styles["field_value"]
                )
            )
        else:
            story.append(Paragraph(stripped, styles["body"]))

        story.append(Spacer(1, 0.05 * cm))

    return story


# ===========================================================================
# Text Extraction Utilities
# ===========================================================================

def _extract_section(
    text: str,
    start_marker: str,
    end_marker: Optional[str],
) -> list[str]:
    """
    Extracts lines between two section markers in the LLM report text.

    Args:
        text        (str)          : Full report text from the LLM.
        start_marker (str)         : Substring that marks the start of the section.
        end_marker   (str | None)  : Substring that marks the end; None = end of text.

    Returns:
        list[str]: Lines belonging to the section (markers excluded).
    """
    lines = text.splitlines()
    capturing  = False
    result: list[str] = []

    for line in lines:
        upper = line.upper()

        if not capturing and start_marker.upper() in upper:
            capturing = True
            continue  # skip the marker line itself

        if capturing:
            if end_marker and end_marker.upper() in upper:
                break
            result.append(line)

    return result


def _parse_markdown_table(lines: list[str]) -> list[list[str]]:
    """
    Converts a markdown-style pipe table into a list of row lists.

        | # | Name | Severity | Score |
        |---|------|----------|-------|
        | 1 | XSS  | High     | 7.0   |

    Returns:
        list[list[str]]: Row data (separator rows are removed).
    """
    rows: list[list[str]] = []

    for line in lines:
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        # Skip separator rows (e.g.  |---|---|---|)
        if re.match(r"^\|[-| :]+\|$", stripped):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if cells:
            rows.append(cells)

    return rows


# ===========================================================================
# Public API
# ===========================================================================

def generate_pdf(report_text: str, output_path: str = "audit_report.pdf") -> bool:
    """
    Converts the LLM-generated audit report text into a professional PDF document.

    The function parses the structured text produced by build_prompt() / run_local_llm()
    and renders it across five sections: Title Page, Executive Summary, Scoring Table,
    Detailed Findings, and Recommendations.

    Args:
        report_text (str) : Full audit report string from llm_engine.analyze_data().
        output_path (str) : Destination file path for the PDF (created or overwritten).

    Returns:
        bool: True on success, False if generation failed (error is logged).

    Raises:
        ValueError: If report_text is empty.
        IOError:    If the output path is not writable.
    """
    if not report_text or not report_text.strip():
        raise ValueError("report_text must not be empty.")

    output_path = os.path.abspath(output_path)
    output_dir  = os.path.dirname(output_path)
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)

    # ── Derived metadata ──────────────────────────────────────────────────
    generated_at = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    report_id    = datetime.utcnow().strftime("AUDIT-%Y%m%d-%H%M%S")

    logger.info("Generating PDF report → %s  (ID: %s)", output_path, report_id)

    # ── Document setup ────────────────────────────────────────────────────
    doc = BaseDocTemplate(
        output_path,
        pagesize=A4,
        leftMargin=MARGIN_LEFT,
        rightMargin=MARGIN_RIGHT,
        topMargin=MARGIN_TOP,
        bottomMargin=MARGIN_BOTTOM,
        title=REPORT_TITLE,
        author="Secure Local AI Auditor",
        subject="Automated Security Audit Report",
        creator="report_generator.py (ReportLab)",
    )

    doc.addPageTemplates([
        _make_title_page_template(doc),
        _make_body_page_template(doc, report_id, generated_at),
    ])

    styles = _build_styles()

    # ── Assemble story ────────────────────────────────────────────────────
    story: list = []

    # Cover page (uses TitlePage template)
    story.append(NextPageTemplate("TitlePage"))
    story.extend(_build_title_page(styles, generated_at, report_id))

    # Switch to body template for all subsequent pages
    story.append(NextPageTemplate("BodyPage"))

    # Section 1 — Executive Summary
    story.extend(_build_executive_summary(report_text, styles))
    story.append(Spacer(1, 0.5 * cm))

    # Section 2 — Scoring Table
    story.extend(_build_scoring_table(report_text, styles))
    story.append(Spacer(1, 0.5 * cm))

    # Section 3 — Detailed Findings
    story.extend(_build_detailed_findings(report_text, styles))
    story.append(Spacer(1, 0.5 * cm))

    # Section 4 — Recommendations
    story.extend(_build_recommendations(report_text, styles))

    # ── Build PDF ─────────────────────────────────────────────────────────
    try:
        doc.build(story)
        logger.info("PDF report generated successfully: %s", output_path)
        return True
    except Exception as exc:
        logger.error("PDF generation failed: %s", exc, exc_info=True)
        return False


# ===========================================================================
# Legacy stub (backward-compatible with earlier placeholder)
# ===========================================================================

def generate_pdf_report(
    analysis_results: str,
    output_path: str = "audit_report.pdf",
) -> bool:
    """
    (Legacy stub) Delegates to generate_pdf().
    Kept for backward-compatibility with code referencing the original placeholder.
    """
    return generate_pdf(analysis_results, output_path)
