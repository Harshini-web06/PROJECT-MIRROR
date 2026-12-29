
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


def generate_pdf_report(risk_result, analysis_results, recommendations):

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=45,
        leftMargin=45,
        topMargin=45,
        bottomMargin=45
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "MirrorTitle",
        parent=styles["Title"],
        textColor=colors.HexColor("#8878D9"),
        fontSize=24,
        spaceAfter=15
    )

    heading_style = ParagraphStyle(
        "MirrorHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#8878D9"),
        spaceBefore=15,
        spaceAfter=10
    )

    body_style = styles["BodyText"]

    content = []

    content.append(Paragraph("MIRROR", title_style))
    content.append(Paragraph(
        "Student Digital Security Report",
        styles["Heading2"]
    ))

    content.append(Spacer(1, 20))

    content.append(Paragraph(
        "DIGITAL FOOTPRINT RISK SUMMARY",
        heading_style
    ))

    content.append(Paragraph(
        f"Risk Score: {risk_result['score']}/100",
        body_style
    ))

    content.append(Paragraph(
        f"Risk Level: {escape(risk_result['level'])}",
        body_style
    ))

    content.append(Paragraph(
        "PROFILE LINK ANALYSIS",
        heading_style
    ))

    profile_data = [["Platform", "Status", "Risk"]]

    for item in analysis_results:
        profile_data.append([
            item["platform"],
            item["status"],
            item["risk"]
        ])

    table = Table(profile_data, colWidths=[130, 150, 150])

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0),
         colors.HexColor("#EEEAFB")),
        ("TEXTCOLOR", (0, 0), (-1, 0),
         colors.HexColor("#514B70")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
        ("PADDING", (0, 0), (-1, -1), 9),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE")
    ]))

    content.append(table)

    content.append(Paragraph(
        "PRIVACY FINDINGS",
        heading_style
    ))

    if risk_result["findings"]:
        for finding in risk_result["findings"]:
            content.append(Paragraph(
                "• " + escape(finding),
                body_style
            ))
            content.append(Spacer(1, 7))
    else:
        content.append(Paragraph(
            "No exposure indicators were reported.",
            body_style
        ))

    content.append(Paragraph(
        "PRIVACY RECOMMENDATIONS",
        heading_style
    ))

    for item in recommendations:
        content.append(Paragraph(
            "<b>" + escape(item["title"]) + "</b>",
            body_style
        ))

        content.append(Paragraph(
            escape(item["message"]),
            body_style
        ))

        content.append(Spacer(1, 10))

    content.append(Spacer(1, 20))

    content.append(Paragraph(
        "Disclaimer: This report is based on self-reported "
        "information and basic URL format checks. It is not "
        "a verified cybersecurity audit or breach assessment.",
        styles["Italic"]
    ))

    content.append(Spacer(1, 10))

    content.append(Paragraph(
        "MIRROR - Your privacy. Your identity. Your control.",
        body_style
    ))

    document.build(content)

    buffer.seek(0)

    return buffer
