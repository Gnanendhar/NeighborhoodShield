"""Take-away files: 30-day plan PDF, bad day card, results file (JSON) with progress, calendar reminders."""

import io
import json
from datetime import date, datetime

import pytest
from pypdf import PdfReader

from engine.baseline import (
    BaselineProblem,
    compare,
    export_results,
    load_baseline,
    usable_answers,
)
from engine.evaluate import evaluate
from engine.insights import free_tools_by_rule, free_tools_for
from engine.loader import load_rules
from engine.planner import Assumptions, build_plan
from engine.reminders import REMINDERS, build_ics
from engine.report import bad_day_card_pdf, plan_pdf, safe
from engine.samples import load_sample, sample_businesses
from engine.score import score

SAMPLES = {b.name: b for b in sample_businesses()}


@pytest.fixture(scope="module")
def taqueria():
    a = load_sample(SAMPLES["taqueria_luna_azul"])
    results = evaluate(a)
    return a, results, score(results), build_plan(results, Assumptions.from_answers(a.answers))


def _text(pdf: bytes) -> str:
    return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf)).pages)


# ---------------------------------------------------------------- PDFs
def test_plan_pdf_has_the_plan_and_a_contractor_appendix(taqueria):
    a, results, card, plan = taqueria
    pdf = plan_pdf(plan, card, results, a.as_of, free_tools_by_rule())
    assert pdf.startswith(b"%PDF")
    text = _text(pdf)
    assert "Your 30-day security plan" in text and "Overall rating: Exposed" in text
    for heading in ("Do this week", "Do this month", "Do with a contractor", "Appendix: technical details"):
        assert heading in text
    for r in results:
        if r.fired:
            assert r.rule.id in text  # every finding is in the appendix
    assert "Free tool:" in text
    assert "not a security test" in text  # self-assessment statement on every page


def test_plan_pdf_never_contains_raw_upload_names(taqueria):
    a, results, card, plan = taqueria
    text = _text(plan_pdf(plan, card, results, a.as_of))
    raw = (SAMPLES["taqueria_luna_azul"] / "uploads" / "users_permissions.csv").read_text(encoding="utf-8")
    names = [line.split(",")[0] for line in raw.splitlines()[1:]]
    distinctive = [n for n in names if "-" in n]  # e.g. cashier-2, former-cashier ("owner" is an ordinary word)
    assert distinctive
    for name in distinctive:
        assert name not in text, name
    assert "user-" in text  # the hashed labels are what the appendix shows


def test_plan_pdf_without_sales_shows_days_only(taqueria):
    a, results, card, _ = taqueria
    plan = build_plan(results, Assumptions(None, {"pos_payments"}))
    text = _text(plan_pdf(plan, card, results, a.as_of))
    assert "days of disruption" in text
    assert "avoids about $" not in text and "avoids about" in text


def test_bad_day_card_is_one_page_with_verified_contacts():
    a = load_sample(SAMPLES["little_sprouts_daycare"])
    pdf = bad_day_card_pdf(a.answers, a.as_of)
    assert len(PdfReader(io.BytesIO(pdf)).pages) == 1
    text = _text(pdf)
    for must in ("In the first hour", "(312) 421-6700", "1-844-SAY-CISA", "Your bank's fraud line",
                 "Where the backup is"):
        assert must in text


def test_text_is_folded_to_what_built_in_fonts_can_print():
    assert safe("a – b “c” → d ≤ e…") == 'a - b "c" -> d <= e...'
    assert safe("café").encode("latin-1")


# ---------------------------------------------------------------- results file
def test_results_file_round_trip(taqueria):
    a, results, card, _ = taqueria
    data = export_results(a.answers, results, card, a.as_of, now=datetime(2026, 12, 8, 12, 0))
    raw = json.loads(data)
    assert raw["format"] == "neighborhoodshield-results" and raw["overall"] == card.overall
    assert "users_permissions" not in data.decode()  # never rows from uploads
    b = load_baseline(data)
    assert b.findings == sorted(r.rule.id for r in results if r.fired)
    assert usable_answers(b) == a.answers


@pytest.mark.parametrize("data, says", [
    (b"not json", "could not be read"),
    (b'{"format": "something-else"}', "not a NeighborhoodShield"),
    (b'{"format": "neighborhoodshield-results", "format_version": 99}', "newer version"),
    (b'{"format": "neighborhoodshield-results", "format_version": 1, "created": "x", "as_of": "2026-01-01"}',
     "damaged"),
    (b" " * (1024 * 1024 + 1), "too large"),
])
def test_bad_results_files_are_refused_plainly(data, says):
    with pytest.raises(BaselineProblem, match=says):
        load_baseline(data)


def test_only_known_answer_codes_are_reused(taqueria):
    a, results, card, _ = taqueria
    raw = json.loads(export_results(a.answers, results, card, a.as_of))
    raw["answers"]["iam_mfa_email"] = "maybe"           # not a valid code
    raw["answers"]["not_a_question"] = "yes"            # unknown question
    raw["answers"]["bp_critical_systems"] = ["email", "<script>"]
    kept = usable_answers(load_baseline(json.dumps(raw).encode()))
    assert "iam_mfa_email" not in kept and "not_a_question" not in kept and "bp_critical_systems" not in kept


def test_progress_counts_fixed_new_and_unchecked(taqueria):
    a, results, card, _ = taqueria
    before = load_baseline(export_results(a.answers, results, card, a.as_of))
    later = load_sample(SAMPLES["taqueria_luna_azul"])
    later.answers.update({"iam_mfa_pos_admin": "yes", "iam_shared_logins": "no", "end_old_devices": "yes"})
    del later.tables["users_permissions"]
    res2 = evaluate(later)
    p = compare(before, res2, score(res2))
    assert "IAM-006" in p.fixed and "IAM-001" in p.fixed
    assert p.new == ["END-005"]
    assert "IAM-010" in p.unchecked_now and "IAM-010" not in p.fixed  # file not uploaded this time
    assert p.overall_change is not None


# ---------------------------------------------------------------- calendar
def test_calendar_file_is_valid_rfc5545():
    ics = build_ics(date(2026, 12, 8), now=datetime(2026, 12, 8, 12, 0)).decode("utf-8")
    lines = ics.split("\r\n")
    assert lines[0] == "BEGIN:VCALENDAR" and lines[-2] == "END:VCALENDAR" and lines[-1] == ""
    assert ics.count("BEGIN:VEVENT") == len(REMINDERS)
    assert all(len(line.encode("utf-8")) <= 75 for line in lines)
    assert "DTSTART;VALUE=DATE:20270107" in ics  # 30-day re-check
    assert ics.count("RRULE:FREQ=MONTHLY") == sum(1 for r in REMINDERS if r.every_months)
    uids = [x for x in lines if x.startswith("UID:")]
    assert len(set(uids)) == len(uids)


def test_reminders_point_at_real_rules():
    ids = {r.id for r in load_rules()}
    for r in REMINDERS:
        assert set(r.why_rules) <= ids


# ---------------------------------------------------------------- free tools
def test_free_tools_are_verified_and_map_to_real_rules():
    ids = {r.id for r in load_rules()}
    tools = {t["tool_id"]: t for ts in free_tools_by_rule().values() for t in ts}
    assert len(tools) >= 13
    for t in tools.values():
        assert t["url"].startswith("https://") and t["url_verified"].startswith("verified 20")
        assert set(t["related_rules"].split(";")) <= ids
    assert [t["tool_id"] for t in free_tools_for(["END-001", "END-006"])].count("ms_defender") == 1
