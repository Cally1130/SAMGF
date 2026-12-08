"""PDF report for the Years 1-2 showcase (requires the optional 'showcase' extra: reportlab)."""
from __future__ import annotations

from reportlab.graphics.shapes import Drawing, Line, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (KeepTogether, ListFlowable, ListItem, PageBreak, Paragraph, Preformatted,
                                SimpleDocTemplate, Spacer, Table, TableStyle)

INK = colors.HexColor("#191919")
INK_2 = colors.HexColor("#666666")
SERIES = colors.HexColor("#257de0")      # result bars (single series)
BAND = colors.HexColor("#d9d9d9")        # target range band
GRID = colors.HexColor("#e6e6e6")
NOTICE = colors.HexColor("#fff4e5")
NOTICE_EDGE = colors.HexColor("#c77700")

SHORT = {1: "Duplicated permission logic", 2: "Access misconfigurations", 3: "Manual deployment steps",
         4: "Config-error rollbacks", 5: "Release reproducibility", 6: "Minor IT support tickets",
         7: "Approval processing time", 8: "Legacy dependency footprint", 9: "Audit traceability coverage",
         10: "Known vulnerability backlog", 11: "Workflow visibility", 12: "Manual coordination",
         13: "Governed AI refactoring"}
STATUS = {"within": "Within target range", "above": "Above target range", "below": "Below target range",
          "meets": "Meets target", "n/a": "n/a", "decreased": "Decreased (no numeric target)",
          "improved": "Improved (no numeric target)", "not_improved": "Not improved"}

styles = getSampleStyleSheet()
H1 = ParagraphStyle("H1", parent=styles["Heading1"], fontName="Helvetica-Bold", fontSize=17, leading=21,
                    textColor=INK, spaceAfter=6)
H2 = ParagraphStyle("H2", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=12.5, leading=16,
                    textColor=INK, spaceBefore=8, spaceAfter=4)
BODY = ParagraphStyle("B", parent=styles["BodyText"], fontName="Helvetica", fontSize=9.5, leading=13, textColor=INK)
SMALL = ParagraphStyle("S", parent=BODY, fontSize=8.5, leading=11, textColor=INK_2)
CELL = ParagraphStyle("C", parent=BODY, fontSize=8.5, leading=10.5, alignment=TA_LEFT)


def _fmt(v):
    if isinstance(v, float):
        return f"{v:,.1f}"
    return f"{v:,}" if isinstance(v, int) else str(v)


def _change(r):
    if r.get("change_text"):
        return r["change_text"]
    if r.get("coverage"):
        return f"{r['after']}% coverage"
    word = "increase" if r.get("higher_is_better") else "reduction"
    return f"{r['change_pct']:.1f}% {word}"


def _target_range(r):
    if r.get("directional"):
        return "None in Exh. 7"
    if r.get("coverage"):
        return "100% coverage"
    return f"{r['low']}%" if r["low"] == r["high"] else f"{r['low']}-{r['high']}%"


def _chart(targets, width=6.9 * inch):
    rows = [r for r in targets if not r.get("coverage") and not r.get("directional")]
    label_w, value_w, row_h, top, bottom = 2.05 * inch, 0.55 * inch, 26, 30, 30
    plot_w = width - label_w - value_w
    height = top + bottom + row_h * len(rows)
    vmax = max(max(r["change_pct"] for r in rows), max(r["high"] for r in rows))
    vmax = (int(vmax / 20) + 1) * 20
    d = Drawing(width, height)
    x0 = label_w

    def x(v):
        return x0 + plot_w * v / vmax

    for tick in range(0, vmax + 1, 20):  # recessive gridlines
        d.add(Line(x(tick), bottom - 4, x(tick), height - top + 4, strokeColor=GRID, strokeWidth=0.6))
        d.add(String(x(tick), bottom - 16, f"{tick}%", fontName="Helvetica", fontSize=7.5, fillColor=INK_2,
                     textAnchor="middle"))
    for i, r in enumerate(rows):
        yc = height - top - row_h * i - row_h / 2
        d.add(String(4, yc - 3, f"{r['id']}. {SHORT[r['id']]}", fontName="Helvetica", fontSize=8.5, fillColor=INK))
        lo, hi = r["low"], r["high"]
        if hi == lo:  # single-value target: draw a narrow band
            lo, hi = lo - 0.6, hi + 0.6
        d.add(Rect(x(lo), yc - 9, x(hi) - x(lo), 18, fillColor=BAND, strokeColor=None))
        d.add(Rect(x(0), yc - 4, max(1, x(r["change_pct"]) - x(0)), 8, fillColor=SERIES, strokeColor=None, rx=2, ry=2))
        d.add(String(x(r["change_pct"]) + 4, yc - 3, f"{r['change_pct']:.0f}%", fontName="Helvetica-Bold",
                     fontSize=8, fillColor=INK))
    d.add(Line(x(0), bottom - 4, x(0), height - top + 4, strokeColor=INK_2, strokeWidth=0.8))
    # legend (two encodings: result bar and target band)
    ly = height - 14
    d.add(Rect(x0, ly - 3, 16, 7, fillColor=SERIES, strokeColor=None, rx=2, ry=2))
    d.add(String(x0 + 21, ly - 2, "Synthetic result (improvement vs. baseline)", fontName="Helvetica", fontSize=7.5,
                 fillColor=INK))
    d.add(Rect(x0 + 205, ly - 5, 16, 11, fillColor=BAND, strokeColor=None))
    d.add(String(x0 + 226, ly - 2, "Roadmap target range", fontName="Helvetica", fontSize=7.5, fillColor=INK))
    return d


def _notice(text):
    t = Table([[Paragraph(text, ParagraphStyle("N", parent=BODY, fontSize=9, leading=12.5))]], colWidths=[6.9 * inch])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), NOTICE), ("BOX", (0, 0), (-1, -1), 1, NOTICE_EDGE),
                           ("LEFTPADDING", (0, 0), (-1, -1), 9), ("RIGHTPADDING", (0, 0), (-1, -1), 9),
                           ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7)]))
    return t


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(INK_2)
    canvas.drawString(0.8 * inch, 0.5 * inch,
                      "Synthetic dental clinic on generated data - no real patient data; not results from any clinic or pilot.")
    canvas.drawRightString(letter[0] - 0.8 * inch, 0.5 * inch, f"Page {doc.page}")
    canvas.restoreState()


def _units_table(data: dict):
    rows = [[Paragraph(f"<b>{h}</b>", CELL) for h in ("Department", "Application", "In the pilot")]]
    for u in data["units"]:
        b = (lambda x: f"<b>{x}</b>") if u["pilot"] else (lambda x: x)
        rows.append([Paragraph(b(u["department"]), CELL), Paragraph(b(u["application"]), CELL),
                     Paragraph(b("Yes") if u["pilot"] else "No", CELL)])
    t = Table(rows, colWidths=[2.6 * inch, 2.6 * inch, 1.2 * inch])
    t.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, 0), 0.8, INK), ("LINEBELOW", (0, 1), (-1, -1), 0.3, GRID),
                           ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    return t


def _roles_table(data: dict):
    rows = [[Paragraph(f"<b>{h}</b>", CELL) for h in ("Framework role (A1)", "Who holds it at the clinic")]]
    for role, who in data["role_labels"].items():
        rows.append([Paragraph(role, CELL), Paragraph(who, CELL)])
    t = Table(rows, colWidths=[1.8 * inch, 4.6 * inch])
    t.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, 0), 0.8, INK), ("LINEBELOW", (0, 1), (-1, -1), 0.3, GRID),
                           ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    return t


def _code(text: str):
    style = ParagraphStyle("Code", parent=CELL, fontName="Courier", fontSize=7.6, leading=9.6)
    return Preformatted(text.rstrip(), style)


def _grid(rows, widths):
    t = Table(rows, colWidths=[w * inch for w in widths], repeatRows=1)
    t.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, 0), 0.8, INK), ("LINEBELOW", (0, 1), (-1, -1), 0.3, GRID),
                           ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    return t


def _b3_section(b3) -> list:
    if not b3:
        return []
    red = ", ".join(f"{v} {k.replace('_', ' ')}" for k, v in b3["redactions"].items()) or "none"
    req_rows = [[Paragraph(f"<b>{h}</b>", CELL) for h in ("Request", "Result", "Reason")]]
    for r in b3["requests"]:
        req_rows.append([Paragraph(r["case"], CELL), Paragraph(r["status"], CELL),
                         Paragraph(r["reason"].replace("_", " "), CELL)])
    gate_rows = [[Paragraph(f"<b>{h}</b>", CELL) for h in ("Release", "Gate", "Why")]]
    for g in b3["release_gate"]:
        gate_rows.append([Paragraph(g["case"], CELL), Paragraph("approved" if g["approved"] else "blocked", CELL),
                          Paragraph("; ".join(g["failures"]) or "all checks passed", CELL)])
    a, rf = b3["audit"], b3["refactor"]
    return [
        PageBreak(),
        Paragraph("Governed AI-assisted code review and refactoring (B3)", H1),
        Paragraph("Target 13 measures B3's refactoring milestone across the pilot; this section shows each "
                  "control on one change. A developer of the clinic's scheduling application asks for an AI review of "
                  f"change {b3['change']}, then for an AI-proposed refactoring (Exhibit 7, Years 1-2: \"embed "
                  "LLM-assisted refactoring tools\"). Every request goes through the framework's governed path: identity "
                  "and scope (A1), model approval by data level and screening (B3), an audit event (A2), "
                  "advisory output, and the release gate (B1). " + b3["note"], BODY),
        Spacer(1, 6),
        Paragraph("What was screened before the code left", H2),
        Paragraph("Code as written (synthetic; the contact details and key are placeholders):", SMALL),
        _code(b3["code_before_screening"]), Spacer(1, 4),
        Paragraph(f"Code the model received ({red} redacted):", SMALL),
        _code(b3["code_sent_to_model"]), Spacer(1, 4),
        Paragraph("Advisory suggestion: " + "; ".join(s["message"] for s in b3["suggestions"]), SMALL),
        Spacer(1, 6),
        Paragraph("AI-proposed refactoring: the model proposes, a person decides", H2),
        Paragraph(f"The proposal is held, not applied ({rf['lines_added']} line added). A front desk staff member's "
                  f"attempt to accept it was {rf['non_developer_decision']}; the developer "
                  f"{rf['decided_by']} {rf['decision']} it. The model {'saw' if rf['model_saw_key'] else 'never saw'} "
                  "the key: placeholders were restored only in the accepted text, which the developer applies. "
                  "Diff shown to the developer:", SMALL),
        _code(rf["diff"]), Spacer(1, 6),
        Paragraph("Who may ask, for what code, with which model", H2),
        _grid(req_rows, [3.6, 0.9, 2.4]),
        Spacer(1, 6),
        KeepTogether([Paragraph("Releasing the change", H2), _grid(gate_rows, [2.8, 0.8, 3.3])]),
        Spacer(1, 6),
        Paragraph(f"Audit: {a['ai_review_events']} AI review events (allowed and refused) and "
                  f"{a['ai_refactor_events']} refactoring events (proposal and decisions) were recorded; AI use the "
                  f"gate counted for the change: {', '.join(b3['ai_use_recorded_for_change'])}; the hash "
                  f"chain is {'intact' if a['chain_intact'] else 'broken'}; the code and the model output "
                  f"{'appear' if a['code_or_output_in_audit'] else 'do not appear'} in the audit trail.", SMALL),
    ]


def build_pdf(data: dict, path) -> None:
    doc = SimpleDocTemplate(str(path), pagesize=letter, leftMargin=0.8 * inch, rightMargin=0.8 * inch,
                            topMargin=0.75 * inch, bottomMargin=0.8 * inch,
                            title="SAMGF Years 1-2 Deliverables Showcase: Synthetic Dental Clinic", author="SAMGF contributors")
    t = data["targets"]
    story = [
        Paragraph("Secure AI-Assisted Modernization and Governance Framework", SMALL),
        Paragraph("Years 1-2 Deliverables Showcase: A Synthetic Dental Clinic", H1),
        _notice("<b>Read this first.</b> Every figure in this report comes from a <b>synthetic dental clinic</b> "
                "generated by the framework's showcase script (fixed random seed). <b>It contains no real patient "
                "data.</b> Patients appear only as placeholder identifiers (for example <i>patient-0001</i>) with "
                "no names, contact details, dates of birth, insurance details or clinical information, and the "
                "scenario does not touch treatment or clinical records. The clinic, its applications, departments, "
                "staff accounts, releases, requests and timings are invented, and each result depends on the scenario "
                "assumptions stated with it. The report shows that each Years 1-2 deliverable works and how each "
                "roadmap target will be measured. It is <b>not</b> a result from any real clinic, institution or pilot, "
                "and it does <b>not</b> predict pilot results: a pilot records its own baseline before adoption "
                "and measures against it. A synthetic scenario has none of a real pilot's adoption effort, so "
                "results above a target range show what the mechanism can do, not what to expect."),
        Spacer(1, 8),
        Paragraph(f"Framework version {data['framework_version']} &middot; seed {data['seed']} &middot; scenario "
                  f"date {data['as_of']} &middot; generated {data['generated_at'].replace('T', ' ')} UTC &middot; "
                  f"{data['departments']} synthetic clinic departments, {data['pilot_departments']} in the pilot", SMALL),
        Spacer(1, 10),
        Paragraph("The synthetic clinic", H2),
        Paragraph("Eight departments, each with one administrative application and 30 staff accounts (8 who can "
                  "update entries, 22 who view them). The Years 1-2 pilot covers the two administrative departments "
                  "in bold. Patient-facing data in the scenario is limited to placeholder appointment and billing "
                  f"entries at data level {data['patient_data_level']} (confidential).", SMALL),
        Spacer(1, 4),
        _units_table(data),
        Spacer(1, 6),
        _roles_table(data),
        PageBreak(),
        Paragraph("Results against the Years 1-2 roadmap targets", H2),
        Paragraph("Each bar is the improvement the synthetic run measured, compared with its baseline. The gray band "
                  "is the target range in the roadmap. Target 9 (audit coverage) is a coverage level, not a change, "
                  "and targets 10-13 have no number in Exhibit 7; they are reported in the table.", SMALL),
        Spacer(1, 4),
        _chart(t),
        Spacer(1, 8),
    ]
    head = ["#", "Roadmap target", "Deliv.", "Baseline", "After", "Change", "Target", "Result"]
    rows = [[Paragraph(f"<b>{h}</b>", CELL) for h in head]]
    for r in t:
        rows.append([Paragraph(str(r["id"]), CELL), Paragraph(r["target"], CELL),
                     Paragraph(", ".join(r["deliverables"]), CELL), Paragraph(_fmt(r["baseline"]), CELL),
                     Paragraph(_fmt(r["after"]), CELL), Paragraph(_change(r), CELL),
                     Paragraph(_target_range(r), CELL), Paragraph(STATUS[r["status"]], CELL)])
    table = Table(rows, colWidths=[0.3, 2.05, 0.55, 0.68, 0.5, 0.95, 0.85, 1.02], repeatRows=1)
    table._argW = [w * inch for w in table._argW]
    table.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, 0), 0.8, INK), ("LINEBELOW", (0, 1), (-1, -1), 0.3, GRID),
                               ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 3),
                               ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
    story += [table, Spacer(1, 6),
              Paragraph("Deliverables: A1 Role and Permission Reference Model; A2 Audit Traceability Schema; "
                        "A3 Access Anomaly Rules Pack; B1 Governance-Aware CI/CD Templates; B2 Release Traceability and "
                        "Drift Monitoring; B3 Governed AI-Assisted Development; C1 Governed Workflow Templates; D1 Legacy "
                        "Modernization Playbook and inventories. Target 13 measures the Years 1-2 milestone \"embed "
                        "LLM-assisted refactoring tools\", for which Exhibit 7 sets no metric.", SMALL),
              PageBreak(),
              Paragraph("How each target was measured", H1)]
    for r in t:
        block = [Paragraph(f"Target {r['id']}. {r['target']}", H2),
                 Paragraph(f"<b>Deliverables:</b> {', '.join(r['deliverables'])} &nbsp;&nbsp; <b>Metric:</b> {r['unit']}"
                           f" &nbsp;&nbsp; <b>Baseline:</b> {_fmt(r['baseline'])} &nbsp;&nbsp; <b>After:</b> "
                           f"{_fmt(r['after'])} &nbsp;&nbsp; <b>Change:</b> {_change(r)} &nbsp;&nbsp; " +
                           (f"<b>Target:</b> none set in Exhibit 7 &nbsp;&nbsp; <b>Result:</b> {r['status'].replace('_', ' ')}"
                           if r.get("directional") else f"<b>Target:</b> {_target_range(r)} ({STATUS[r['status']].lower()})"), BODY),
                 Spacer(1, 3),
                 Paragraph(f"<b>What the framework did:</b> {r['mechanism']}", BODY),
                 Paragraph("<b>Scenario assumptions:</b>", BODY),
                 ListFlowable([ListItem(Paragraph(a, BODY), leftIndent=10) for a in r["assumptions"]],
                              bulletType="bullet", start="-", leftIndent=12, bulletFontSize=8),
                 Spacer(1, 4)]
        story.append(KeepTogether(block))
    story += _b3_section(data.get("b3_demonstration"))
    story += [PageBreak(), Paragraph("Appendix A. Baseline release procedure (target 3)", H2)]
    steps = next(r for r in t if r["id"] == 3)["steps"]
    srows = [[Paragraph("<b>#</b>", CELL), Paragraph("<b>Manual step at baseline</b>", CELL),
              Paragraph("<b>After B1</b>", CELL)]]
    for i, (s, auto) in enumerate(steps, 1):
        srows.append([Paragraph(str(i), CELL), Paragraph(s, CELL),
                      Paragraph("Automated pipeline job" if auto else "Still manual", CELL)])
    st = Table(srows, colWidths=[0.3 * inch, 4.6 * inch, 2.0 * inch])
    st.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, 0), 0.8, INK), ("LINEBELOW", (0, 1), (-1, -1), 0.3, GRID)]))
    story += [st, Spacer(1, 10),
              Paragraph("Appendix B. Reproducing this report", H2),
              Paragraph("From the repository root: <font face='Courier'>python -m pip install -e framework -e "
                        "showcase</font> then <font face='Courier'>samgf-showcase --out showcase/output</font>. The same "
                        "seed gives the same figures; <font face='Courier'>results.json</font> holds every value in this "
                        "report. The scenario code is in <font face='Courier'>showcase/src/samgf_showcase/scenario.py"
                        "</font>; the showcase uses the framework only through its public package.", BODY),
              Paragraph("Appendix C. Limitations", H2),
              ListFlowable([ListItem(Paragraph(x, BODY), leftIndent=10) for x in [
                  "All data is synthetic. Scenario choices (pilot size, error rates, notice delays, request mix) "
                  "drive the size of each result; change them in showcase.py and the results change.",
                  "The framework is a reference implementation, not production identity or access-management "
                  "software. It has not been security-reviewed or deployed at any institution.",
                  "The A3 rules, the D1 inventories and the B3 screens are pattern-based; on real data they will "
                  "have false positives and false negatives that this synthetic run does not show.",
                  "The release gate checks the evidence a pipeline records; it does not itself run scanners or verify "
                  "signatures.",
                  "Targets are design objectives for a pilot. Only a pilot's own before-and-after measurement can show "
                  "whether a target is met."]], bulletType="bullet", start="-", leftIndent=12, bulletFontSize=8)]
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
