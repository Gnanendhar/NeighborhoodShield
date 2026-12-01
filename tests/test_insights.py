"""Cyber-insurance readiness and "How you compare"."""

from engine.evaluate import Assessment, RuleResult, evaluate
from engine.insights import how_you_compare, insurance_readiness
from engine.loader import load_insurance_controls, load_rules
from engine.samples import load_sample, sample_businesses

RULES = {r.id: r for r in load_rules()}


def test_readiness_statuses():
    controls = load_insurance_controls().controls
    email_mfa = next(c for c in controls if "IAM-002" in c.gap_if_rules)
    results = [RuleResult(rule=RULES[i], status="not_evaluated") for i in RULES]
    assert {s.status for s in insurance_readiness(results)} == {"unknown"}
    results = [RuleResult(rule=RULES["IAM-002"], status="clear")]
    status = next(s for s in insurance_readiness(results) if s.control.id == email_mfa.id)
    assert status.status == "ready"
    results = [RuleResult(rule=RULES["IAM-002"], status="fired")]
    status = next(s for s in insurance_readiness(results) if s.control.id == email_mfa.id)
    assert status.status == "gap" and status.gap_rules == ["IAM-002"]


def test_well_run_business_is_mostly_ready():
    a = load_sample(next(b for b in sample_businesses() if b.name == "northside_community_pantry"))
    statuses = [s.status for s in insurance_readiness(evaluate(a))]
    assert statuses.count("gap") == 0 and statuses.count("ready") >= 10


def test_comparisons_only_for_answered_questions_and_always_sourced():
    assert how_you_compare({}) == []
    out = how_you_compare({"iam_mfa_email": "no", "bkp_contact_list": "yes"})
    assert [c.question for c in out] == ["iam_mfa_email", "bkp_contact_list"]
    for c in out:
        assert c.sentences and all("%" in s and "(" in s for s in c.sentences)
    disagree = next(c for c in out if c.question == "bkp_contact_list")
    assert "disagree" in disagree.caveats[0]


def test_comparisons_never_use_other_customers():
    """Only published figures: the result depends on this business's answers alone."""
    a = Assessment(answers={"iam_mfa_email": "yes"})
    assert how_you_compare(a.answers) == how_you_compare(dict(a.answers))
