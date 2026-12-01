"""Business Survival Security Planner: what the findings could cost in days closed and dollars, and what to fix first.

Exposure per scenario (brief Appendix D; values in rules/scenarios.yaml):

    days     = downtime_days (+ extra days from "No plan for a bad day" if that scenario is active)
    exposure = days x daily sales x dependency + recovery cost
    dependency = 1.0 if the scenario hits a system the owner said they cannot run without, else 0.5

Every number is a low-high range, and the owner can change the two assumptions
it rests on (daily sales and which systems they cannot run without). With no
sales figure the Planner shows days only, never an invented dollar amount.

Ranking: each fired rule takes a share of its scenario's exposure in proportion
to its severity weight; each of its fixes takes an equal part of that share.
Fixes are ranked by disruption avoided per dollar. Every fix counts as at least
MIN_FIX_COST so free fixes are compared by how much they avoid.

Lists (the 30-day plan):
    Do with a contractor  fixes marked for a contractor or priced as contractor time
    Do this week          free fixes of an hour or less for fix-now and fix-soon findings:
                          fix-now first, then fix-soon, best value first, up to THIS_WEEK_MINUTES
    Do this month         everything else
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from .evaluate import RuleResult
from .loader import load_scenarios
from .schemas import SEVERITY_WEIGHT, CostTier, Scenario, Severity, Who

# Midpoint of each daily-sales answer. "More than $12,000" uses $12,000 so the estimate stays conservative.
SALES_MIDPOINT = {"under_500": 250, "500_1500": 1000, "1500_3000": 2250, "3000_6000": 4500,
                  "6000_12000": 9000, "over_12000": 12000}
LABOR_RATE = 150          # dollars per hour of outside IT help (rules/scenarios.yaml header)
COST_DOLLARS = {CostTier.free: 0, CostTier.low: 100, CostTier.moderate: 500}  # contractor: priced by effort
MIN_FIX_COST = 25         # floor used only for ranking, so free fixes are compared by what they avoid
THIS_WEEK_MINUTES = 240   # about half a day of the owner's time
MULTIPLIER_KEY = "no_incident_plan"


@dataclass
class Assumptions:
    daily_sales: float | None = None              # None: show days only
    critical_systems: set[str] = field(default_factory=set)

    @classmethod
    def from_answers(cls, answers: dict) -> Assumptions:
        band = answers.get("bp_daily_sales_band")
        systems = answers.get("bp_critical_systems") or []
        return cls(daily_sales=SALES_MIDPOINT.get(band), critical_systems=set(systems))


@dataclass
class ScenarioExposure:
    scenario: Scenario
    rules: list[RuleResult]
    dependency: float
    days_low: float
    days_high: float
    dollars_low: float | None
    dollars_high: float | None
    text_flags: list[str]

    @property
    def days_mid(self) -> float:
        return (self.days_low + self.days_high) / 2

    @property
    def dollars_mid(self) -> float | None:
        return None if self.dollars_low is None else (self.dollars_low + self.dollars_high) / 2


@dataclass
class PlanItem:
    action: str
    cost_tier: CostTier
    effort: str
    effort_minutes: int
    who: Who
    rule_ids: list[str] = field(default_factory=list)
    rule_titles: list[str] = field(default_factory=list)
    severity: Severity = Severity.low
    avoided_days: float = 0.0             # days of disruption avoided (dependency-weighted)
    avoided_dollars: float | None = None  # None when no sales figure

    @property
    def cost_dollars(self) -> float:
        if self.cost_tier == CostTier.contractor:
            return self.effort_minutes / 60 * LABOR_RATE
        return COST_DOLLARS[self.cost_tier]

    @property
    def value_per_dollar(self) -> float:
        avoided = self.avoided_dollars if self.avoided_dollars is not None else self.avoided_days
        return avoided / max(self.cost_dollars, MIN_FIX_COST)

    @property
    def needs_contractor(self) -> bool:
        return self.who == Who.contractor or self.cost_tier == CostTier.contractor


@dataclass
class Plan:
    assumptions: Assumptions
    exposures: list[ScenarioExposure]
    this_week: list[PlanItem]
    this_month: list[PlanItem]
    with_contractor: list[PlanItem]
    no_plan_active: bool = False

    @property
    def largest(self) -> ScenarioExposure | None:
        """The single scenario with the biggest exposure. Scenarios are never added together:
        each is a separate 'if this happened' estimate, not a forecast that all of them will."""
        return self.exposures[0] if self.exposures else None


def _exposure(s: Scenario, rules: list[RuleResult], a: Assumptions, extra: tuple[float, float]) -> ScenarioExposure:
    dep = 1.0 if set(s.systems_affected) & a.critical_systems else 0.5
    lo, hi = s.downtime_days_low + extra[0], s.downtime_days_high + extra[1]
    if a.daily_sales is None:
        d_lo = d_hi = None
    else:
        d_lo = lo * a.daily_sales * dep + s.recovery_cost_usd
        d_hi = hi * a.daily_sales * dep + s.recovery_cost_usd
    return ScenarioExposure(scenario=s, rules=rules, dependency=dep, days_low=lo, days_high=hi,
                            dollars_low=d_lo, dollars_high=d_hi, text_flags=list(s.text_flags))


def build_plan(results: Iterable[RuleResult], assumptions: Assumptions) -> Plan:
    scenarios = load_scenarios()
    fired = [r for r in results if r.fired]
    by_scenario: dict[str, list[RuleResult]] = {}
    for r in fired:
        by_scenario.setdefault(r.rule.scenario, []).append(r)

    no_plan_rules = by_scenario.pop(MULTIPLIER_KEY, [])
    mult = scenarios[MULTIPLIER_KEY]
    extra = (mult.extra_days_low, mult.extra_days_high) if no_plan_rules else (0.0, 0.0)

    exposures = [_exposure(scenarios[k], rs, assumptions, extra) for k, rs in by_scenario.items()]
    exposures.sort(key=lambda e: (-(e.dollars_high or 0), -e.days_high * e.dependency, e.scenario.key))

    # Share of avoided disruption per fired rule.
    avoided: dict[str, tuple[float, float | None]] = {}
    for e in exposures:
        total_w = sum(SEVERITY_WEIGHT[r.rule.severity] for r in e.rules)
        for r in e.rules:
            share = SEVERITY_WEIGHT[r.rule.severity] / total_w
            dollars = None if e.dollars_mid is None else e.dollars_mid * share
            avoided[r.rule.id] = (e.days_mid * e.dependency * share, dollars)
    if no_plan_rules and exposures:
        extra_mid = (extra[0] + extra[1]) / 2
        days = sum(extra_mid * e.dependency for e in exposures)
        dollars = None if assumptions.daily_sales is None else days * assumptions.daily_sales
        total_w = sum(SEVERITY_WEIGHT[r.rule.severity] for r in no_plan_rules)
        for r in no_plan_rules:
            share = SEVERITY_WEIGHT[r.rule.severity] / total_w
            avoided[r.rule.id] = (days * share, None if dollars is None else dollars * share)

    # One plan item per distinct action; a rule's avoided share is split across its fixes.
    items: dict[str, PlanItem] = {}
    severity_rank = {s: i for i, s in enumerate(SEVERITY_WEIGHT)}  # critical first
    for r in fired:
        days, dollars = avoided.get(r.rule.id, (0.0, None if assumptions.daily_sales is None else 0.0))
        n = len(r.rule.fixes)
        for fx in r.rule.fixes:
            it = items.get(fx.action)
            if it is None:
                it = items[fx.action] = PlanItem(action=fx.action, cost_tier=fx.cost_tier, effort=fx.effort,
                                                 effort_minutes=fx.effort_minutes, who=fx.who,
                                                 severity=r.rule.severity,
                                                 avoided_dollars=None if dollars is None else 0.0)
            it.rule_ids.append(r.rule.id)
            it.rule_titles.append(r.rule.title)
            it.avoided_days += days / n
            if dollars is not None:
                it.avoided_dollars = (it.avoided_dollars or 0.0) + dollars / n
            if severity_rank[r.rule.severity] < severity_rank[it.severity]:
                it.severity = r.rule.severity

    ranked = sorted(items.values(), key=lambda i: (-i.value_per_dollar, severity_rank[i.severity], i.effort_minutes,
                                                   i.action))
    contractor = [it for it in ranked if it.needs_contractor]
    owner = [it for it in ranked if not it.needs_contractor]
    # The week is filled fix-now first, then fix-soon, each best value first, within the time budget.
    eligible = [it for it in owner if it.severity in (Severity.critical, Severity.high)
                and it.cost_tier == CostTier.free and it.effort_minutes <= 60]
    this_week, used = [], 0
    for it in sorted(eligible, key=lambda i: (severity_rank[i.severity], -i.value_per_dollar, i.effort_minutes)):
        if used + it.effort_minutes <= THIS_WEEK_MINUTES:
            this_week.append(it)
            used += it.effort_minutes
    chosen = {id(it) for it in this_week}
    this_month = [it for it in owner if id(it) not in chosen]
    return Plan(assumptions=assumptions, exposures=exposures, this_week=this_week, this_month=this_month,
                with_contractor=contractor, no_plan_active=bool(no_plan_rules))
