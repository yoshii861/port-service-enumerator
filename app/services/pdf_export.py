"""
PDF generation service for scan reports.
Uses reportlab platypus for structured, multi-page-safe PDF output.
"""
from io import BytesIO
from datetime import datetime

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.lib.colors import HexColor, white, black
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, KeepTogether,
)
from reportlab.lib.enums import TA_RIGHT, TA_CENTER

# ── Colour palette matching the web app theme ──────────────────────────────
NAVY   = HexColor('#1a2a4a')
GOLD   = HexColor('#ffbf00')
LIGHT  = HexColor('#f1f5f9')
BORDER = HexColor('#e2e8f0')
DANGER = HexColor('#dc3545')
WARN   = HexColor('#f59e0b')
OK     = HexColor('#22c55e')
GREY   = HexColor('#64748b')


def _risk_colour(risk_str):
    r = (risk_str or '').lower()
    if r == 'high':   return DANGER
    if r == 'medium': return WARN
    if r == 'low':    return OK
    return GREY


def _build_styles():
    return {
        'app_title': ParagraphStyle(
            'app_title', fontName='Helvetica-Bold', fontSize=17,
            textColor=NAVY, leading=21,
        ),
        'report_label': ParagraphStyle(
            'report_label', fontName='Helvetica-Bold', fontSize=20,
            textColor=GOLD, leading=24, alignment=TA_RIGHT,
        ),
        'section': ParagraphStyle(
            'section', fontName='Helvetica-Bold', fontSize=11,
            textColor=NAVY, leading=15, spaceBefore=12, spaceAfter=5,
        ),
        'meta_label': ParagraphStyle(
            'meta_label', fontName='Helvetica-Bold', fontSize=7,
            textColor=GREY, leading=10, spaceAfter=1,
        ),
        'meta_value': ParagraphStyle(
            'meta_value', fontName='Helvetica', fontSize=10,
            textColor=black, leading=13,
        ),
        'body': ParagraphStyle(
            'body', fontName='Helvetica', fontSize=9,
            textColor=black, leading=13, spaceAfter=3,
        ),
        'bullet': ParagraphStyle(
            'bullet', fontName='Helvetica', fontSize=9,
            textColor=black, leading=13, leftIndent=10, spaceAfter=3,
        ),
        'port_heading': ParagraphStyle(
            'port_heading', fontName='Helvetica-Bold', fontSize=9,
            textColor=NAVY, leading=12, spaceBefore=6, spaceAfter=2,
        ),
        'small': ParagraphStyle(
            'small', fontName='Helvetica', fontSize=8,
            textColor=GREY, leading=11, spaceAfter=2,
        ),
        'th': ParagraphStyle(
            'th', fontName='Helvetica-Bold', fontSize=8,
            textColor=white, leading=11,
        ),
        'td': ParagraphStyle(
            'td', fontName='Helvetica', fontSize=8,
            textColor=black, leading=11,
        ),
        'footer': ParagraphStyle(
            'footer', fontName='Helvetica', fontSize=7,
            textColor=GREY, leading=10, alignment=TA_CENTER,
        ),
    }


def _meta_cell(label, value, s, value_colour=black):
    """Return a [label_para, value_para] pair for the metadata grid."""
    val_style = ParagraphStyle(
        f'mv_{label}', parent=s['meta_value'], textColor=value_colour
    )
    return [
        Paragraph(label.upper(), s['meta_label']),
        Paragraph(str(value) if value else '—', val_style),
    ]


def generate_scan_pdf(scan, ports, advice_list):
    """
    Build a PDF scan report and return it as a seeked BytesIO buffer.

    Args:
        scan        : dict from get_scan_details()["scan"]
        ports       : list of enriched port dicts (each has an "explanation" key)
        advice_list : list of advice strings parsed from scan["advice"]

    Returns:
        BytesIO buffer ready for send_file()
    """
    buffer = BytesIO()
    page_w, _ = A4
    margin = 2 * cm
    usable_w = page_w - 2 * margin

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=margin, rightMargin=margin,
        topMargin=margin,  bottomMargin=margin,
        title=f"Scan Report – {scan.get('target_ip', 'Unknown')}",
        author="Open Port Scanner Tool",
    )

    s = _build_styles()
    elems = []

    # ── HEADER ────────────────────────────────────────────────────────────
    header_table = Table(
        [[Paragraph("Open Port Scanner Tool", s['app_title']),
          Paragraph("SCAN REPORT", s['report_label'])]],
        colWidths=[usable_w * 0.6, usable_w * 0.4],
    )
    header_table.setStyle(TableStyle([
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
    ]))
    elems.append(header_table)
    elems.append(HRFlowable(width='100%', thickness=2, color=GOLD, spaceAfter=10))

    # ── METADATA GRID ─────────────────────────────────────────────────────
    risk     = scan.get('risk') or 'Unknown'
    ts       = scan.get('timestamp')
    ts_str   = ts.strftime('%Y-%m-%d %H:%M:%S') if hasattr(ts, 'strftime') else str(ts or '—')
    os_fp    = scan.get('os_fingerprint') or 'Unknown'
    conf     = f"{scan.get('confidence', 0)}%"

    meta_pairs = [
        (_meta_cell('Target IP',      scan.get('target_ip', '—'), s),
         _meta_cell('Timestamp',      ts_str, s)),
        (_meta_cell('OS Fingerprint', os_fp, s),
         _meta_cell('Confidence',     conf, s)),
        (_meta_cell('Risk Level',     risk, s, _risk_colour(risk)),
         _meta_cell('Open Ports',     str(len(ports)), s)),
    ]

    cw = usable_w / 4
    meta_rows = [[lp[0], lp[1], rp[0], rp[1]] for lp, rp in meta_pairs]
    meta_table = Table(meta_rows, colWidths=[cw * 0.8, cw * 1.2, cw * 0.8, cw * 1.2])
    meta_ts = [
        ('GRID',          (0, 0), (-1, -1), 0.5, BORDER),
        ('VALIGN',        (0, 0), (-1, -1), 'TOP'),
        ('TOPPADDING',    (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ('LEFTPADDING',   (0, 0), (-1, -1), 8),
        ('RIGHTPADDING',  (0, 0), (-1, -1), 8),
    ]
    for i in range(len(meta_rows)):
        meta_ts.append(('BACKGROUND', (0, i), (-1, i), LIGHT if i % 2 == 0 else white))
    meta_table.setStyle(TableStyle(meta_ts))
    elems.append(meta_table)
    elems.append(Spacer(1, 14))

    # ── OPEN PORTS TABLE ──────────────────────────────────────────────────
    elems.append(Paragraph("Open Ports", s['section']))

    if ports:
        port_rows = [[
            Paragraph('PORT',             s['th']),
            Paragraph('SERVICE',          s['th']),
            Paragraph('VERSION / BANNER', s['th']),
        ]]
        for p in ports:
            ver = str(p.get('version') or p.get('banner') or '—')
            port_rows.append([
                Paragraph(str(p.get('port', '—')), s['td']),
                Paragraph(str(p.get('service') or 'Unknown'), s['td']),
                Paragraph(ver[:140], s['td']),
            ])

        port_table = Table(
            port_rows,
            colWidths=[usable_w * 0.12, usable_w * 0.22, usable_w * 0.66],
            repeatRows=1,
        )
        port_ts = [
            ('BACKGROUND',    (0, 0), (-1, 0),  NAVY),
            ('GRID',          (0, 0), (-1, -1),  0.5, BORDER),
            ('VALIGN',        (0, 0), (-1, -1),  'TOP'),
            ('TOPPADDING',    (0, 0), (-1, -1),  5),
            ('BOTTOMPADDING', (0, 0), (-1, -1),  5),
            ('LEFTPADDING',   (0, 0), (-1, -1),  6),
            ('RIGHTPADDING',  (0, 0), (-1, -1),  6),
        ]
        for i in range(1, len(port_rows)):
            port_ts.append(('BACKGROUND', (0, i), (-1, i), LIGHT if i % 2 == 0 else white))
        port_table.setStyle(TableStyle(port_ts))
        elems.append(port_table)
    else:
        elems.append(Paragraph("No open ports were detected during this scan.", s['body']))

    elems.append(Spacer(1, 12))

    # ── SECURITY ANALYSIS ─────────────────────────────────────────────────
    elems.append(HRFlowable(width='100%', thickness=0.5, color=BORDER, spaceAfter=0))
    elems.append(Paragraph("Risk Explanation", s['section']))
    elems.append(Paragraph(
        str(scan.get('explanation') or 'No explanation available.'), s['body']
    ))
    elems.append(Spacer(1, 6))

    # ── RECOMMENDED ACTIONS ───────────────────────────────────────────────
    elems.append(Paragraph("Recommended Actions", s['section']))
    if advice_list:
        for item in advice_list:
            elems.append(Paragraph(f"•  {item}", s['bullet']))
    else:
        elems.append(Paragraph("No specific recommendations available.", s['body']))

    elems.append(Spacer(1, 12))

    # ── EDUCATIONAL NOTES ─────────────────────────────────────────────────
    if ports:
        elems.append(HRFlowable(width='100%', thickness=0.5, color=BORDER, spaceAfter=0))
        elems.append(Paragraph("Educational Notes", s['section']))
        elems.append(Paragraph(
            "The following notes explain the security implications of each detected open port.",
            s['small'],
        ))
        elems.append(Spacer(1, 6))

        for p in ports:
            elems.append(KeepTogether([
                Paragraph(
                    f"Port {p.get('port')} — {p.get('service') or 'Unknown'}",
                    s['port_heading'],
                ),
                Paragraph(
                    str(p.get('explanation') or 'No details available.'), s['body']
                ),
                HRFlowable(width='100%', thickness=0.3, color=BORDER, spaceAfter=4),
            ]))

    # ── FOOTER ────────────────────────────────────────────────────────────
    elems.append(Spacer(1, 18))
    elems.append(HRFlowable(width='100%', thickness=1.5, color=GOLD, spaceAfter=5))
    elems.append(Paragraph(
        "© 2025 BSc Cyber Security Final Project – Open University TM470  "
        "·  Aligned with CYBOK v1.1 and NCSC Ethical Guidelines  "
        f"·  Generated {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        s['footer'],
    ))

    doc.build(elems)
    buffer.seek(0)
    return buffer
