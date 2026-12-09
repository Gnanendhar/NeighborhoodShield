"""The owner's results file (JSON): save it, bring it back next time, and see what changed.

Privacy: the file holds the owner's own answers, scores and the IDs of findings.
It never holds rows from uploaded files. It is downloaded to the owner's device
and only read back when they upload it themselves; nothing is kept on a server.

Safety: a returned file is size-capped, parsed as plain JSON, validated against
a strict schema, and only known question codes are reused.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from . import __version__
from .evaluate import RuleResult
from .loader import load_rules, load_strings
from .schemas import Module
from .score import Scorecard

FORMAT = "neighborhoodshield-results"
FORMAT_VERSION = 1
MAX_BYTES = 1024 * 1024


class BaselineProblem(ValueError):
    """Owner-facing reason a results file could not be used."""


class Baseline(BaseModel):
    model_config = ConfigDict(extra="ignore")

    format: Literal["neighborhoodshield-results"]
    format_version: int = Field(ge=1, le=FORMAT_VERSION)
    created: datetime
    as_of: date
    app_version: str = ""
    answers: dict[str, Any] = Field(default_factory=dict)
    overall: int | None = Field(default=None, ge=0, le=100)
    tier: Literal["exposed", "fragile", "developing", "resilient"] | None = None
    modules: dict[str, int | None] = Field(default_factory=dict)
    findings: list[str] = Field(default_factory=list)
    not_checked: list[str] = Field(default_factory=list)


def export_results(answers: dict, results: list[RuleResult], card: Scorecard, as_of: date,
                   now: datetime | None = None) -> bytes:
    data = {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        "created": (now or datetime.now(UTC)).isoformat(timespec="seconds"),
        "as_of": as_of.isoformat(),
        "app_version": __version__,
        "note": "Your NeighborhoodShield check-up. Keep this file; upload it next time to see what improved. "
                "It contains your answers but never the rows of files you uploaded.",
        "answers": answers,
        "overall": card.overall,
        "tier": card.tier,
        "modules": {m.value: ms.score for m, ms in card.modules.items()},
        "findings": sorted(r.rule.id for r in results if r.fired),
        "not_checked": sorted(r.rule.id for r in results if r.status == "not_evaluated"),
    }
    return json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")


def load_baseline(data: bytes) -> Baseline:
    if len(data) > MAX_BYTES:
        raise BaselineProblem("This file is too large to be a NeighborhoodShield results file.")
    try:
        raw = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BaselineProblem("This is not a NeighborhoodShield results file (it could not be read as JSON).") from exc
    if not isinstance(raw, dict) or raw.get("format") != FORMAT:
        raise BaselineProblem("This is not a NeighborhoodShield results file.")
    if isinstance(raw.get("format_version"), int) and raw["format_version"] > FORMAT_VERSION:
        raise BaselineProblem("This file was made by a newer version of NeighborhoodShield.")
    try:
        return Baseline.model_validate(raw)
    except ValidationError as exc:
        raise BaselineProblem("This results file is damaged or was edited, so it cannot be used.") from exc


def usable_answers(b: Baseline) -> dict[str, Any]:
    """Previous answers that still match today's questions and answer codes; everything else is dropped."""
    out: dict[str, Any] = {}
    for q in load_strings()["questions"]:
        if q["id"] not in b.answers:
            continue
        v = b.answers[q["id"]]
        if q["type"] == "text":
            if isinstance(v, str) and len(v) <= 253:
                out[q["id"]] = v
            continue
        codes = {"yes", "no", "dont_know"} if q["type"] == "ynd" else set(q["options"])
        if q["type"] == "multi":
            if isinstance(v, list) and v and all(isinstance(x, str) and x in codes for x in v):
                out[q["id"]] = v
        elif isinstance(v, str) and v in codes:
            out[q["id"]] = v
    return out


@dataclass
class Progress:
    previous: Baseline
    overall_change: int | None
    tier_before: str | None
    tier_now: str | None
    module_changes: dict[Module, tuple[int | None, int | None]] = field(default_factory=dict)
    fixed: list[str] = field(default_factory=list)       # was a finding, now checked and clear
    new: list[str] = field(default_factory=list)         # now a finding, was not one before
    still_open: list[str] = field(default_factory=list)
    unchecked_now: list[str] = field(default_factory=list)  # was a finding, not checked this time


def compare(previous: Baseline, results: list[RuleResult], card: Scorecard) -> Progress:
    known = {r.id for r in load_rules()}
    status = {r.rule.id: r.status for r in results}
    before = {i for i in previous.findings if i in known}
    now = {i for i, s in status.items() if s == "fired"}
    p = Progress(
        previous=previous,
        overall_change=None if previous.overall is None or card.overall is None else card.overall - previous.overall,
        tier_before=previous.tier, tier_now=card.tier,
        module_changes={m: (previous.modules.get(m.value), ms.score) for m, ms in card.modules.items()},
        fixed=sorted(i for i in before if status.get(i) == "clear"),
        new=sorted(now - before),
        still_open=sorted(now & before),
        unchecked_now=sorted(i for i in before if status.get(i) == "not_evaluated"),
    )
    return p
