
#!/usr/bin/env python3
"""Render the SDSSA Markdown report to a paginated PDF using ReportLab."""

import re
import sys
import html
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, KeepTogether
)
from pypdf import PdfReader


ROOT = Path(__file__).resolve().parents[1]
FONT_DIR = Path("/usr/share/fonts/truetype/dejavu")

pdfmetrics.registerFont(TTFont("DejaVu", str(FONT_DIR / "DejaVuSans.ttf")))
pdfmetrics.registerFont(TTFont("DejaVu-Bold", str(FONT_DIR / "DejaVuSans-Bold.ttf")))
pdfmetrics.registerFont(TTFont("DejaVu-Mono", str(FONT_DIR / "DejaVuSansMono.ttf")))

pdfmetrics.registerFontFamily(
    "DejaVu",
    normal="DejaVu",
    bold="DejaVu-Bold",
    italic="DejaVu",
    boldItalic="DejaVu-Bold",
)

PAGE_SIZE = A4
LEFT = RIGHT = 19 * mm
TOP = 18 * mm
BOTTOM = 17 * mm

styles = getSampleStyleSheet()

styles.add(ParagraphStyle(
    name="ReportTitle", parent=styles["Title"],
    fontName="DejaVu-Bold", fontSize=17, leading=21,
    alignment=TA_CENTER, spaceAfter=10
))
styles.add(ParagraphStyle(
    name="ReportH1", parent=styles["Heading1"],
    fontName="DejaVu-Bold", fontSize=13, leading=16,
    spaceBefore=10, spaceAfter=5, keepWithNext=True
))
styles.add(ParagraphStyle(
    name="ReportH2", parent=styles["Heading2"],
    fontName="DejaVu-Bold", fontSize=11, leading=14,
    spaceBefore=7, spaceAfter=4, keepWithNext=True
))
styles.add(ParagraphStyle(
    name="ReportH3", parent=styles["Heading3"],
    fontName="DejaVu-Bold", fontSize=10, leading=13,
    spaceBefore=5, spaceAfter=3, keepWithNext=True
))
styles.add(ParagraphStyle(
    name="ReportBody", parent=styles["BodyText"],
    fontName="DejaVu", fontSize=8.7, leading=11.4,
    alignment=TA_LEFT, spaceAfter=4
))
styles.add(ParagraphStyle(
    name="ReportBullet", parent=styles["BodyText"],
    fontName="DejaVu", fontSize=8.5, leading=11,
    leftIndent=12, firstLineIndent=-8, spaceAfter=2
))
styles.add(ParagraphStyle(
    name="ReportTable", parent=styles["BodyText"],
    fontName="DejaVu", fontSize=7.1, leading=9,
    spaceAfter=0
))
styles.add(ParagraphStyle(
    name="ReportTableHeader", parent=styles["BodyText"],
    fontName="DejaVu-Bold", fontSize=7.1, leading=9,
    spaceAfter=0
))
styles.add(ParagraphStyle(
    name="ReportCode", parent=styles["Code"],
    fontName="DejaVu-Mono", fontSize=7.5, leading=9
))


def inline_markup(text):
    """Convert basic Markdown inline formatting to ReportLab markup."""
    text = html.escape(text, quote=False)

    text = re.sub(
        r"`([^`]+)`",
        lambda m: f'<font name="DejaVu-Mono">{m.group(1)}</font>',
        text
    )
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<i>\1</i>", text)

    return text


def parse_table_row(line):
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def draw_page(canvas, doc):
    canvas.saveState()
    width, height = PAGE_SIZE

    canvas.setStrokeColor(colors.HexColor("#B7C2CC"))
    canvas.setLineWidth(0.5)
    canvas.line(LEFT, 12 * mm, width - RIGHT, 12 * mm)

    canvas.setFont("DejaVu", 7)
    canvas.setFillColor(colors.HexColor("#555555"))
    canvas.drawString(LEFT, 8 * mm, "SDSSA Group Project — Static Analysis")
    canvas.drawRightString(width - RIGHT, 8 * mm, f"Page {doc.page}")

    canvas.restoreState()


def build_story(markdown):
    lines = markdown.splitlines()
    story = []
    i = 0

    while i < len(lines):
        line = lines[i].strip()

        if not line:
            i += 1
            continue

        if line == "---":
            story.append(Spacer(1, 3))
            story.append(HRFlowable(
                width="100%", thickness=0.5,
                color=colors.HexColor("#AAB4BE")
            ))
            story.append(Spacer(1, 4))
            i += 1
            continue

        if line.startswith("|"):
            rows = []

            while i < len(lines) and lines[i].strip().startswith("|"):
                cells = parse_table_row(lines[i])
                if not all(re.fullmatch(r"[:\-\s]+", c or " ") for c in cells):
                    rows.append(cells)
                i += 1

            if rows:
                column_count = max(len(row) for row in rows)
                normalized = [
                    row + [""] * (column_count - len(row))
                    for row in rows
                ]

                data = []
                for row_index, row in enumerate(normalized):
                    style = "ReportTableHeader" if row_index == 0 else "ReportTable"
                    data.append([
                        Paragraph(inline_markup(cell), styles[style])
                        for cell in row
                    ])

                table = Table(
                    data,
                    repeatRows=1,
                    hAlign="LEFT",
                    splitByRow=1
                )
                table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EDF2")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#172B3A")),
                    ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#B7C2CC")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]))
                story.extend([table, Spacer(1, 6)])
            continue

        if line.startswith("# "):
            story.append(Paragraph(inline_markup(line[2:]), styles["ReportTitle"]))
            i += 1
            continue

        if line.startswith("## "):
            story.append(Paragraph(inline_markup(line[3:]), styles["ReportH1"]))
            i += 1
            continue

        if line.startswith("### "):
            story.append(Paragraph(inline_markup(line[4:]), styles["ReportH2"]))
            i += 1
            continue

        if line.startswith("- ") or line.startswith("* "):
            story.append(Paragraph(
                "• " + inline_markup(line[2:]),
                styles["ReportBullet"]
            ))
            i += 1
            continue

        if re.match(r"^\d+\.\s", line):
            item = re.sub(r"^\d+\.\s*", "", line)
            story.append(Paragraph(
                inline_markup(line.split(".", 1)[0] + ". ") + inline_markup(item),
                styles["ReportBullet"]
            ))
            i += 1
            continue

        story.append(Paragraph(inline_markup(line), styles["ReportBody"]))
        i += 1

    return story


def main():
    if len(sys.argv) != 3:
        raise SystemExit(
            "Usage: python tools/render_report.py INPUT.md OUTPUT.pdf"
        )

    source = Path(sys.argv[1])
    output = Path(sys.argv[2])

    if not source.is_file():
        raise SystemExit(f"Input report not found: {source}")

    markdown = source.read_text(encoding="utf-8")
    story = build_story(markdown)

    doc = SimpleDocTemplate(
        str(output),
        pagesize=PAGE_SIZE,
        rightMargin=RIGHT,
        leftMargin=LEFT,
        topMargin=TOP,
        bottomMargin=BOTTOM,
        title="SDSSA Group Project Report",
        author="SDSSA Group",
    )

    doc.build(story, onFirstPage=draw_page, onLaterPages=draw_page)

    reader = PdfReader(str(output))
    page_count = len(reader.pages)
    extracted = "\n".join(page.extract_text() or "" for page in reader.pages)

    print(f"PDF created: {output}")
    print(f"Pages: {page_count}")
    print(f"Extracted text characters: {len(extracted)}")
    print(f"Source Markdown words: {len(markdown.split())}")

    if page_count > 6:
        print("WARNING: PDF exceeds the six-page content limit.")
    else:
        print("PASS: PDF is within the six-page limit.")


if __name__ == "__main__":
    main()
