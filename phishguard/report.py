"""PDF report generation with ReportLab."""
import io
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

LEVEL_COLOR = {"High": "#B3261E", "Medium": "#B7791F", "Low": "#2E7D5B"}
SEV_COLOR = {"high": "#B3261E", "medium": "#B7791F", "low": "#5B6776", "info": "#1F4E5F"}


def build_pdf(a: dict) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18*mm, rightMargin=18*mm, topMargin=16*mm, bottomMargin=16*mm,
                            title=f"PhishGuard report #{a.get('id', '')}")
    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9.5, leading=13)
    small = ParagraphStyle("s", parent=body, fontSize=8, textColor=colors.HexColor("#5B6776"))
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=12, spaceBefore=12, spaceAfter=4)
    P = lambda t, s=body: Paragraph(t, s)

    lvl = a["level"]; col = LEVEL_COLOR[lvl]
    story = [P("PhishGuard analysis report", ss["Title"]),
             P(f"Analysis #{a.get('id', '-')} &middot; {escape(a.get('created', ''))} &middot; type: {a['type']}", small),
             Spacer(1, 6)]
    shown = a.get("defanged") or a["input"]
    story += [P(f"<b>Subject:</b> {escape(str(shown))[:300]}")]
    score_tbl = Table([[P(f"<font size=22 color='{col}'><b>{a['score']}/100</b></font>"),
                        P(f"<font size=14 color='{col}'><b>{lvl} risk</b></font>")]], colWidths=[40*mm, 60*mm])
    score_tbl.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))
    story += [Spacer(1, 6), score_tbl]
    if a.get("ml_probability") is not None:
        story.append(P(f"ML phishing probability: {a['ml_probability']:.1%} &middot; rule-based score: {a['rule_score']}/100", small))

    story.append(P("Findings", h2))
    rows = [[P("<b>Severity</b>"), P("<b>Finding</b>")]]
    for f in a["findings"]:
        rows.append([P(f"<font color='{SEV_COLOR[f['severity']]}'><b>{f['severity'].upper()}</b></font>"),
                     P(f"<b>{escape(f['title'])}</b><br/>{escape(f['detail'])}")])
    t = Table(rows, colWidths=[22*mm, 150*mm], repeatRows=1)
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D5DBE2")),
                           ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EEF1F4")),
                           ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(t)

    if a.get("links"):
        story.append(P("Links found in the email (not opened)", h2))
        for l in a["links"]:
            story.append(P(f"&bull; {escape(l['defanged'][:110])} &mdash; <b>{l['level']}</b> ({l['score']})"))

    story.append(P("Recommended actions", h2))
    for r in a["recommendations"]:
        story.append(P(f"&bull; {escape(r)}"))

    story += [Spacer(1, 14), P("<b>Important:</b> This report is a risk estimate produced by static analysis and a machine-learning model. "
                               "It is not a guarantee that a message or link is safe or malicious. PhishGuard never opens, visits or "
                               "downloads submitted links. Verify suspicious messages through an independent, trusted channel.", small)]
    doc.build(story)
    return buf.getvalue()
