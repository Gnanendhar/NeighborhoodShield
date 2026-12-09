"""Extensions shown with the results: cyber-insurance readiness and "How you compare".

Neither stores or compares anyone else's answers. Readiness is worked out from
this business's own rule results; comparisons use published, dated surveys in
data/reference/smb_benchmarks.csv.
"""

from __future__ import annotations

import csv
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache
from typing import Literal

from .evaluate import RuleResult
from .loader import load_benchmark_links, load_insurance_controls
from .paths import REFERENCE_DIR
from .schemas import InsuranceControl

Readiness = Literal["ready", "gap", "unknown"]


@dataclass
class ControlStatus:
    control: InsuranceControl
    status: Readiness
    gap_rules: list[str]    # rule ids that fired


def insurance_readiness(results: Iterable[RuleResult]) -> list[ControlStatus]:
    """Gap if any mapped rule fired; ready if none fired and at least one could be checked; else unknown."""
    by_id = {r.rule.id: r for r in results}
    out = []
    for c in load_insurance_controls().controls:
        rs = [by_id[i] for i in c.gap_if_rules if i in by_id]
        fired = [r.rule.id for r in rs if r.fired]
        checked = [r for r in rs if r.status != "not_evaluated"]
        status: Readiness = "gap" if fired else "ready" if checked else "unknown"
        out.append(ControlStatus(control=c, status=status, gap_rules=fired))
    return out


@cache
def benchmarks() -> dict[str, dict]:
    with (REFERENCE_DIR / "smb_benchmarks.csv").open(encoding="utf-8") as fh:
        return {r["metric_id"]: r for r in csv.DictReader(fh)}


@dataclass
class Comparison:
    question: str
    answer: object
    sentences: list[str]     # one per published figure, each with its publisher and date
    caveats: list[str]


def how_you_compare(answers: dict) -> list[Comparison]:
    """Published survey figures next to the owner's own answers, for the questions they answered."""
    bm = benchmarks()
    out = []
    for link in load_benchmark_links().links:
        if link.question not in answers or answers[link.question] in (None, "", []):
            continue
        sentences, caveats = [], []
        for mid in link.metric_ids:
            row = bm[mid]
            value = row["value_pct"] or row["value_text"]
            sentences.append(link.owner_sentence.format(value_pct=value, publisher=row["publisher"],
                                                        fieldwork=row["fieldwork"], metric=row["metric"]))
            if row.get("caveat"):
                caveats.append(f"{row['publisher']}: {row['caveat']}")
        if len({bm[m]["publisher"] for m in link.metric_ids}) > 1:
            caveats.insert(0, "These surveys disagree, so both are shown with who was asked.")
        out.append(Comparison(question=link.question, answer=answers[link.question], sentences=sentences,
                              caveats=caveats))
    return out


@cache
def free_tools_by_rule() -> dict[str, list[dict]]:
    """rule id -> free tools that help fix it (data/reference/free_tools.csv)."""
    out: dict[str, list[dict]] = {}
    with (REFERENCE_DIR / "free_tools.csv").open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            for rid in row["related_rules"].split(";"):
                out.setdefault(rid.strip(), []).append(row)
    return out


def free_tools_for(rule_ids: Iterable[str]) -> list[dict]:
    """Distinct free tools for a set of rules, in a stable order."""
    seen: dict[str, dict] = {}
    for rid in rule_ids:
        for t in free_tools_by_rule().get(rid, []):
            seen.setdefault(t["tool_id"], t)
    return list(seen.values())
