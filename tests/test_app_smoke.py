"""Streamlit smoke test: every page renders, and the sample flow reaches real findings."""

from pathlib import Path

import pytest

AppTest = pytest.importorskip("streamlit.testing.v1").AppTest

APP = str(Path(__file__).resolve().parent.parent / "app" / "streamlit_app.py")
PAGES = ["Start", "Questionnaire", "Results", "Planner", "Rule catalog", "Sample businesses", "Real-world data"]


def _app():
    return AppTest.from_file(APP, default_timeout=30).run()


@pytest.mark.parametrize("page", PAGES)
def test_page_renders(page):
    at = _app()
    at.sidebar.radio[0].set_value(page).run()
    assert not at.exception, at.exception


def test_follow_up_question_appears_only_when_relevant():
    at = _app()
    at.sidebar.radio[0].set_value("Questionnaire").run()
    labels = [r.label for r in at.radio]
    follow_up = "Does that remote connection ask for a code or an app approval in addition to a password?"
    assert follow_up not in labels
    remote = next(r for r in at.radio if r.label.startswith("Does anyone connect to a business computer"))
    remote.set_value("yes").run()
    assert follow_up in [r.label for r in at.radio]


def test_sample_business_flows_through_to_findings():
    at = _app()
    at.sidebar.radio[0].set_value("Questionnaire").run()
    at.selectbox(key="sample_choice").set_value("Taqueria Luna Azul (sample)").run()
    next(b for b in at.button if b.label.startswith("Fill in")).click().run()
    assert not at.exception, at.exception
    at.sidebar.radio[0].set_value("Results").run()
    assert not at.exception, at.exception
    titles = [e.label for e in at.expander]
    assert any("Shared logins" in t for t in titles), titles
    assert any("Administrator accounts without multi-factor authentication" in t for t in titles), titles
    # Hashed labels only: the sample's raw user names never reach the page.
    page_text = " ".join(str(c.value) for c in at.caption)
    assert "former-cashier" not in page_text and "user-" in page_text


def test_results_page_without_answers_explains_what_to_do():
    at = _app()
    at.sidebar.radio[0].set_value("Results").run()
    assert any("Answer some questions first" in i.value for i in at.info)


def test_results_are_grouped_by_area_and_include_email_and_update_findings():
    at = _app()
    at.sidebar.radio[0].set_value("Questionnaire").run()
    at.selectbox(key="sample_choice").set_value("Little Sprouts Home Daycare (sample)").run()
    next(b for b in at.button if b.label.startswith("Fill in")).click().run()
    assert any("littlesprouts-daycare.example" in m.value for m in at.markdown), "sample email check not shown"
    at.sidebar.radio[0].set_value("Results").run()
    assert not at.exception, at.exception
    headers = [h.value for h in at.subheader]
    areas = ["Logins and passwords", "Wi-Fi, internet, and remote access", "Updates", "Computers, tablets, and phones",
             "Backups and bad days"]
    assert [h.split(" · ")[0] for h in headers[:5]] == areas, headers
    assert all(h.endswith("/100") for h in headers[:5]), headers
    page = " ".join(str(m.value) for m in at.markdown)
    assert "Overall rating" in page and "Exposed" in page
    titles = " | ".join(e.label for e in at.expander)
    assert "Anyone can send email pretending to be your business" in titles
    assert "Device operating system past end of life" in titles or "Computer running an operating system" in titles


def _load_sample(at, name):
    at.sidebar.radio[0].set_value("Questionnaire").run()
    at.selectbox(key="sample_choice").set_value(name).run()
    next(b for b in at.button if b.label.startswith("Fill in")).click().run()


def test_results_show_legal_flags_insurance_and_comparisons():
    at = _app()
    _load_sample(at, "Taqueria Luna Azul (sample)")
    at.sidebar.radio[0].set_value("Results").run()
    assert not at.exception, at.exception
    headers = [h.value for h in at.subheader]
    for h in ("Things to know", "Cyber-insurance readiness", "How you compare"):
        assert h in headers, headers
    assert len(at.dataframe) >= 1


def test_planner_shows_ranges_and_a_30_day_plan():
    at = _app()
    _load_sample(at, "Taqueria Luna Azul (sample)")
    at.sidebar.radio[0].set_value("Planner").run()
    assert not at.exception, at.exception
    page = " ".join(str(m.value) for m in at.markdown)
    assert "Biggest risk" in page and "Ransomware on the main computer" in page
    assert "Do this week" in page and "$" in page
    at.number_input[0].set_value(0).run()  # owner prefers not to use a sales figure
    assert not at.exception, at.exception
    assert any("Add your typical daily sales" in i.value for i in at.info)
    labels = " ".join(e.label for e in at.expander)
    assert "days of disruption" in labels and "$" not in labels



def test_planner_offers_all_four_downloads():
    at = _app()
    _load_sample(at, "Taqueria Luna Azul (sample)")
    at.sidebar.radio[0].set_value("Planner").run()
    assert not at.exception, at.exception
    labels = [b.proto.label for b in at.get("download_button")]
    for want in ("30-day plan (PDF)", "Bad day card (PDF)", "My results file (JSON)", "Check-up reminders (calendar)"):
        assert want in labels, labels


def test_results_show_progress_against_last_check_up():
    from engine.baseline import export_results, load_baseline
    from engine.evaluate import evaluate
    from engine.samples import load_sample, sample_businesses
    from engine.score import score

    biz = next(b for b in sample_businesses() if b.name == "taqueria_luna_azul")
    a = load_sample(biz)
    a.answers["iam_mfa_pos_admin"] = "no"
    res = evaluate(a)
    earlier = load_baseline(export_results(a.answers, res, score(res), a.as_of))
    at = _app()
    _load_sample(at, "Taqueria Luna Azul (sample)")
    at.session_state["baseline"] = earlier
    at.sidebar.radio[0].set_value("Results").run()
    assert not at.exception, at.exception
    assert any(h.value.startswith("Since your check-up on") for h in at.subheader)
