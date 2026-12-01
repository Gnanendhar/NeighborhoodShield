"""Planner: exposure ranges, assumptions, fix ranking and the 30-day lists."""

import pytest

from engine.evaluate import RuleResult, evaluate
from engine.loader import load_rules, load_scenarios, load_strings
from engine.planner import (
    MIN_FIX_COST,
    SALES_MIDPOINT,
    THIS_WEEK_MINUTES,
    Assumptions,
    build_plan,
)
from engine.samples import load_sample, sample_businesses
from engine.schemas import CostTier, Severity, Who
from tests.helpers import questions

RULES = {r.id: r for r in load_rules()}
SCEN = load_scenarios()


def fired(*ids):
    return [RuleResult(rule=RULES[i], status="fired", evidence=["x"]) for i in ids]


def test_sales_midpoints_cover_every_answer_except_prefer_not():
    codes = set(questions()["bp_daily_sales_band"]["options"])
    assert set(SALES_MIDPOINT) == codes - {"prefer_not"}
    assert Assumptions.from_answers({"bp_daily_sales_band": "prefer_not"}).daily_sales is None
    a = Assumptions.from_answers({"bp_daily_sales_band": "1500_3000", "bp_critical_systems": ["email"]})
    assert a.daily_sales == 2250 and a.critical_systems == {"email"}


def test_exposure_formula_and_dependency():
    s = SCEN["account_takeover_fraud"]  # systems: email, payroll
    critical = build_plan(fired("IAM-002"), Assumptions(1000, {"email"})).exposures[0]
    assert critical.dependency == 1.0
    assert (critical.days_low, critical.days_high) == (s.downtime_days_low, s.downtime_days_high)
    assert critical.dollars_low == s.downtime_days_low * 1000 + s.recovery_cost_usd
    assert critical.dollars_high == s.downtime_days_high * 1000 + s.recovery_cost_usd
    other = build_plan(fired("IAM-002"), Assumptions(1000, {"pos_payments"})).exposures[0]
    assert other.dependency == 0.5
    assert other.dollars_high == s.downtime_days_high * 1000 * 0.5 + s.recovery_cost_usd


def test_no_plan_adds_extra_days_to_every_other_scenario_and_is_not_its_own_risk():
    m = SCEN["no_incident_plan"]
    base = build_plan(fired("IAM-002"), Assumptions(1000, {"email"})).exposures[0]
    plus = build_plan(fired("IAM-002", "BKP-005"), Assumptions(1000, {"email"}))
    e = plus.exposures[0]
    assert plus.no_plan_active and len(plus.exposures) == 1
    assert (e.days_low, e.days_high) == (base.days_low + m.extra_days_low, base.days_high + m.extra_days_high)
    item = next(i for i in plus.this_week + plus.this_month if "BKP-005" in i.rule_ids)
    assert item.avoided_days > 0


def test_without_sales_there_are_no_dollar_figures():
    p = build_plan(fired("IAM-002", "BKP-001"), Assumptions(None, {"email"}))
    assert all(e.dollars_low is None and e.dollars_high is None for e in p.exposures)
    assert all(i.avoided_dollars is None for i in p.this_week + p.this_month + p.with_contractor)
    assert all(i.avoided_days > 0 for i in p.this_week + p.this_month)


def test_largest_is_a_single_scenario_never_a_sum():
    p = build_plan(fired("IAM-002", "BKP-001", "NET-005"), Assumptions(2000, {"email", "records"}))
    assert p.largest is p.exposures[0]
    assert p.largest.dollars_high == max(e.dollars_high for e in p.exposures)


def test_lists_split_every_fix_once_and_follow_their_rules():
    a = load_sample(next(b for b in sample_businesses() if b.name == "fade_and_shine_salon"))
    results = evaluate(a)
    p = build_plan(results, Assumptions.from_answers(a.answers))
    items = p.this_week + p.this_month + p.with_contractor
    expected_actions = {fx.action for r in results if r.fired for fx in r.rule.fixes}
    assert {i.action for i in items} == expected_actions
    assert len(items) == len({i.action for i in items})  # shared fixes are merged, never listed twice
    assert sum(i.effort_minutes for i in p.this_week) <= THIS_WEEK_MINUTES
    for i in p.this_week:
        assert i.cost_tier == CostTier.free and i.effort_minutes <= 60
        assert i.severity in (Severity.critical, Severity.high) and not i.needs_contractor
    assert all(i.needs_contractor for i in p.with_contractor)
    assert not any(i.needs_contractor for i in p.this_month)
    for lst in (p.this_month, p.with_contractor):
        values = [i.value_per_dollar for i in lst]
        assert values == sorted(values, reverse=True)
    ranks = [list(Severity).index(i.severity) for i in p.this_week]
    assert ranks == sorted(ranks)  # fix-now before fix-soon


def test_every_quick_free_fix_now_item_makes_this_week():
    for b in sample_businesses():
        a = load_sample(b)
        p = build_plan(evaluate(a), Assumptions.from_answers(a.answers))
        quick_critical = [i for i in p.this_month if i.severity == Severity.critical
                          and i.cost_tier == CostTier.free and i.effort_minutes <= 60]
        if quick_critical:  # only allowed when the week is already full of fix-now work
            assert all(i.severity == Severity.critical for i in p.this_week)


def test_shared_fix_collects_every_rule_it_helps():
    p = build_plan(fired("IAM-003", "IAM-004"), Assumptions(1000, {"email"}))
    shared = "Write a one-line rule: the day someone leaves, their logins are turned off."
    item = next(i for i in p.this_week + p.this_month if i.action == shared)
    assert item.rule_ids == ["IAM-003", "IAM-004"]


def test_contractor_fix_is_priced_by_effort():
    p = build_plan(fired("NET-007"), Assumptions(1000, {"pos_payments"}))
    item = p.with_contractor[0]
    assert item.who == Who.contractor or item.cost_tier == CostTier.contractor
    assert item.cost_dollars >= MIN_FIX_COST


def test_well_run_business_gets_a_short_plan():
    a = load_sample(next(b for b in sample_businesses() if b.name == "northside_community_pantry"))
    p = build_plan(evaluate(a), Assumptions.from_answers(a.answers))
    assert len(p.this_week + p.this_month + p.with_contractor) <= 2


@pytest.mark.parametrize("key", sorted({f for s in SCEN.values() for f in s.text_flags}))
def test_every_scenario_warning_has_owner_text(key):
    text = load_strings()["results"]["text_flags"][key]
    assert len(text.split()) <= 40


def test_planner_strings_present():
    P = load_strings()["planner"]
    for key in ("intro", "sales_label", "systems_label", "biggest", "no_sales", "method", "empty"):
        assert P[key]
    assert set(P["list_help"]) == set(load_strings()["results"]["plan_lists"])
