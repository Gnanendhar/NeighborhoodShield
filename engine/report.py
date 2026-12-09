"""PDF downloads, built in memory with fpdf2: the 30-day plan (with a contractor appendix) and the "bad day" card.

Built-in PDF fonts cover Latin-1 only, so text is folded to safe equivalents
(curly quotes, dashes, arrows) instead of bundling a font file: smaller to host,
and identical on every server.
"""

from __future__ import annotations

import csv
from datetime import date

from fpdf import FPDF

from .evaluate import RuleResult
from .loader import load_strings
from .paths import REFERENCE_DIR
from .planner import Plan, PlanItem
from .score import Scorecard

NAVY = (31, 58, 95)
GREY = (90, 90, 90)
TIER_RGB = {"exposed": (180, 35, 24), "fragile": (220, 104, 3), "developing": (202, 133, 4),
            "resilient": (59, 124, 15)}
_FOLD = {"‘": "'", "’": "'", "“": '"', "”": '"', "–": "-", "—": " - ",
         "→": "->", "≤": "<=", "≥": ">=", "…": "...", " ": " ", "•": "-",
         "·": "-", "™": "(TM)"}


def safe(text: object) -> str:
    s = str(text)
    for k, v in _FOLD.items():
        s = s.replace(k, v)
    return s.encode("latin-1", "replace").decode("latin-1")


class _Doc(FPDF):
    def __init__(self, title: str):
        super().__init__(format="Letter")
        self.doc_title = title
        self.set_auto_page_break(auto=True, margin=18)
        self.set_margins(16, 16, 16)
        self.S = load_strings()

    def header(self):
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(*NAVY)
        self.cell(0, 6, safe(f"{self.S['app']['name']}  |  {self.doc_title}"), new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(*NAVY)
        self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
        self.ln(3)
        self.set_text_color(0, 0, 0)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "", 7)
        self.set_text_color(*GREY)
        self.multi_cell(0, 3.2, safe(self.S["statements"]["self_assessment"]), align="C", new_x="LMARGIN", new_y="NEXT")
        self.cell(0, 3.2, safe(f"{self.S['app']['builder_credit']}  |  page {self.page_no()}"), align="C")
        self.set_text_color(0, 0, 0)

    def h1(self, text: str):
        self.set_font("Helvetica", "B", 18)
        self.set_text_color(*NAVY)
        self.multi_cell(0, 9, safe(text), new_x="LMARGIN", new_y="NEXT")
        self.set_text_color(0, 0, 0)

    def h2(self, text: str):
        self.ln(2)
        self.set_font("Helvetica", "B", 13)
        self.set_text_color(*NAVY)
        self.multi_cell(0, 7, safe(text), new_x="LMARGIN", new_y="NEXT")
        self.set_text_color(0, 0, 0)

    def body(self, text: str, size: float = 10, style: str = "", color=(0, 0, 0), h: float = 5):
        self.set_font("Helvetica", style, size)
        self.set_text_color(*color)
        self.multi_cell(0, h, safe(text), new_x="LMARGIN", new_y="NEXT")
        self.set_text_color(0, 0, 0)

    def checkbox_item(self, title: str, detail: str):
        if self.get_y() > self.h - 40:
            self.add_page()
        y = self.get_y() + 1
        self.set_draw_color(60, 60, 60)
        self.rect(self.l_margin, y, 3.6, 3.6)
        self.set_x(self.l_margin + 6)
        self.set_font("Helvetica", "B", 10)
        self.multi_cell(0, 5, safe(title), new_x="LMARGIN", new_y="NEXT")
        if detail:
            self.set_x(self.l_margin + 6)
            self.set_font("Helvetica", "", 8.5)
            self.set_text_color(*GREY)
            self.multi_cell(0, 4.2, safe(detail), new_x="LMARGIN", new_y="NEXT")
            self.set_text_color(0, 0, 0)
        self.ln(1.5)


def _money(x: float | None) -> str:
    return "" if x is None else f"${x:,.0f}"


def _item_detail(it: PlanItem, S: dict, show_dollars: bool) -> str:
    gain = (f"avoids about {_money(it.avoided_dollars)}" if show_dollars and it.avoided_dollars is not None
            else f"avoids about {it.avoided_days:.1f} days of disruption")
    who = it.who.value.replace("_", " ")
    return (f"{S['results']['cost_tiers'][it.cost_tier.value]} - about {it.effort} - {who} - {gain}\n"
            f"Because of: {'; '.join(it.rule_titles)}")


def plan_pdf(plan: Plan, card: Scorecard, results: list[RuleResult], as_of: date,
             tools: dict[str, list[dict]] | None = None) -> bytes:
    """The 30-day plan for the owner, plus a technical appendix to hand to a contractor."""
    S = load_strings()
    R, P = S["results"], S["planner"]
    tools = tools or {}
    doc = _Doc("30-day security plan")
    doc.add_page()
    doc.h1("Your 30-day security plan")
    doc.body(f"Check-up date: {as_of:%B %d, %Y}", 9, color=GREY)
    doc.ln(2)
    if card.tier:
        doc.set_font("Helvetica", "B", 15)
        doc.set_text_color(*TIER_RGB[card.tier])
        doc.cell(0, 8, safe(f"Overall rating: {R['posture_tiers'][card.tier]}  ({card.overall}/100)"),
                 new_x="LMARGIN", new_y="NEXT")
        doc.set_text_color(0, 0, 0)
        doc.body(R["posture_tier_help"][card.tier])
    else:
        doc.body(R["no_tier"])
    doc.ln(1)
    doc.set_font("Helvetica", "", 9.5)
    titles = {s["id"]: s["title"] for s in S["sections"]}
    for m, ms in card.modules.items():
        score = f"{ms.score}/100" if ms.score is not None else R["not_checked"]
        doc.cell(110, 5.5, safe(titles.get(m.value, m.value)), border="B")
        doc.cell(0, 5.5, safe(score), border="B", align="R", new_x="LMARGIN", new_y="NEXT")

    show_dollars = plan.assumptions.daily_sales is not None
    if plan.largest:
        e = plan.largest
        doc.h2(f"{P['biggest']}: {e.scenario.name}")
        rng = (f"{_money(e.dollars_low)} to {_money(e.dollars_high)}, " if show_dollars else "")
        doc.body(f"{rng}{e.days_low:g} to {e.days_high:g} days of disruption. {e.scenario.description_plain}")
        doc.body(S["statements"]["estimates"], 8.5, color=GREY, h=4)

    for key, items in (("this_week", plan.this_week), ("this_month", plan.this_month),
                       ("with_contractor", plan.with_contractor)):
        if not items:
            continue
        doc.h2(f"{R['plan_lists'][key]} ({len(items)})")
        doc.body(P["list_help"][key], 8.5, color=GREY, h=4)
        doc.ln(1)
        for it in items:
            detail = _item_detail(it, S, show_dollars)
            names = sorted({t["name"] for rid in it.rule_ids for t in tools.get(rid, [])})
            if names:
                detail += "\nFree tool: " + ", ".join(names)
            doc.checkbox_item(it.action, detail)

    fired = [r for r in results if r.fired]
    if fired:
        doc.add_page()
        doc.h1("Appendix: technical details for your IT helper")
        doc.body("Each finding with its rule, the evidence from this check-up, and the CIS Controls v8.1 safeguards. "
                 "Account and device names in the evidence were replaced with labels.", 9, color=GREY)
        for r in fired:
            rule = r.rule
            if doc.get_y() > doc.h - 50:
                doc.add_page()
            doc.ln(2)
            doc.body(f"{rule.id}  {rule.title}  [{R['severity'][rule.severity.value]}]", 10.5, "B")
            doc.body(rule.finding_technical, 9)
            refs = f"CIS v8.1: {', '.join(rule.cis_safeguards)}"
            if rule.attack:
                refs += f"  |  MITRE ATT&CK: {', '.join(rule.attack)}"
            if rule.nist_csf:
                refs += f"  |  NIST CSF 2.0: {', '.join(rule.nist_csf)}"
            doc.body(refs, 8.5, color=GREY, h=4)
            if r.evidence:
                doc.body("Evidence: " + "; ".join(r.evidence), 8.5, color=GREY, h=4)
    return bytes(doc.output())


def _contacts() -> list[dict]:
    with (REFERENCE_DIR / "incident_contacts_illinois.csv").open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def bad_day_card_pdf(answers: dict, as_of: date) -> bytes:
    """One page to print and keep by the register: first hour, who to call, where the backup is."""
    S = load_strings()
    doc = _Doc("Bad day card")
    doc.set_auto_page_break(auto=False)
    doc.add_page()
    doc.h1("If something goes wrong")
    doc.body("Keep this page somewhere everyone can find it, away from the computer.", 9, color=GREY)

    doc.h2("In the first hour")
    for step in (
        "Unplug the affected computer from the network (cable and Wi-Fi). Do not turn it off.",
        "If money moved, call your bank's fraud line now: the sooner they know, the better the chance of a recall.",
        "Do not pay anyone and do not reply to the criminals.",
        "Write down what you saw and when. Take photos of any message on the screen.",
        "Call your IT helper and, if you have it, your insurance breach hotline before paying for any repair.",
    ):
        doc.checkbox_item(step, "")

    doc.h2("Who to call")
    contacts = _contacts()
    doc.set_font("Helvetica", "", 7.5)
    doc.set_draw_color(180, 180, 180)
    with doc.table(col_widths=(34, 30, 36), line_height=3.6, padding=0.8, first_row_as_headings=True, text_align="LEFT",
                   borders_layout="HORIZONTAL_LINES") as table:
        head = table.row()
        for h in ("Who", "Phone or web", "When to call"):
            head.cell(h)
        for c in contacts:
            own = c["contact_id"].startswith("owner_")
            reach = "" if own else (c["phone"] or c["web_or_email"])
            row = table.row()
            row.cell(safe(c["organization"]))
            row.cell(safe(reach) if reach else "_____________________")
            row.cell(safe(c["purpose"]))
    doc.body(f"Public contacts verified {max(c['verified_on'] for c in contacts if c['verified_on'])}.", 7.5,
             color=GREY, h=4)

    doc.h2("Where the backup is")
    q = {x["id"]: x for x in S["questions"]}
    locs = answers.get("bkp_locations") or []
    if answers.get("bkp_backed_up") == "yes" and locs:
        labels = [q["bkp_locations"]["options"].get(x, x) for x in locs]
        doc.body("Your answers say: " + "; ".join(labels) + ".")
    else:
        doc.body("Your answers do not show a working backup yet. Making one is in your 30-day plan.")
    doc.body("Restored by: ____________________________   Phone: ____________________", 10)

    doc.h2("Keep taking payments")
    if answers.get("bp_paper_fallback") == "yes":
        doc.body("You said you can keep working on paper. Keep the forms and a phone card reader with this card.")
    else:
        doc.body("Plan a backup way to take payments, for example a phone card reader, and keep it charged.")
    doc.body(f"Made {as_of:%B %d, %Y}. Check the phone numbers every six months.", 8, color=GREY, h=4)
    return bytes(doc.output())
