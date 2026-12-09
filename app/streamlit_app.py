"""NeighborhoodShield AI — Streamlit front end.

Renders the questionnaire from content/strings.yaml (Quick Check / Full
Assessment tiers with follow-up logic), accepts the optional upload templates,
and shows findings from every implemented rule (engine/evaluate.py).

Privacy: answers and uploads live only in st.session_state (this browser
session). Uploads are validated and redacted the moment they are read
(engine/ingest.py). Nothing is written to disk.

Run locally:  streamlit run app/streamlit_app.py
"""

from __future__ import annotations

import secrets
import sys
from collections import Counter
from datetime import date
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.baseline import BaselineProblem, compare, export_results, load_baseline, usable_answers  # noqa: E402
from engine.evaluate import Assessment, evaluate, evaluate_legal_flags  # noqa: E402
from engine.ingest import ingest  # noqa: E402
from engine.insights import free_tools_by_rule, free_tools_for, how_you_compare, insurance_readiness  # noqa: E402
from engine.loader import (  # noqa: E402
    load_benchmark_links,
    load_insurance_controls,
    load_legal_flags,
    load_rules,
    load_scenarios,
    load_strings,
)
from engine.lookups import LookupProblem, check_email_domain  # noqa: E402
from engine.paths import REFERENCE_DIR, SAMPLE_DIR  # noqa: E402
from engine.planner import Assumptions, build_plan  # noqa: E402
from engine.reminders import build_ics  # noqa: E402
from engine.report import bad_day_card_pdf, plan_pdf  # noqa: E402
from engine.samples import load_profile, load_sample, sample_businesses  # noqa: E402
from engine.score import DEVELOPING_BELOW, EXPOSED_BELOW, FRAGILE_BELOW, score  # noqa: E402

S = load_strings()
RULE_TITLES = {r.id: r.title for r in load_rules()}
st.set_page_config(page_title=S["app"]["name"], page_icon="🛡️", layout="centered")

SEV_ORDER = ["critical", "high", "medium", "low"]
SEV_COLORS = {"critical": "#B42318", "high": "#DC6803", "medium": "#CA8504", "low": "#3B7C0F"}
SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}
TEMPLATE_TITLES = {
    "users_permissions": "Logins and permissions (users_permissions)",
    "firewall_rules": "Router and firewall rules (firewall_rules)",
    "patch_inventory": "Devices and updates (patch_inventory)",
    "endpoint_protection": "Antivirus, encryption, screen lock (endpoint_protection)",
    "backup_jobs": "Backups (backup_jobs)",
}

state = st.session_state
state.setdefault("answers", {})
state.setdefault("uploaded_tables", {})   # validated + redacted rows from the owner's files
state.setdefault("sample_tables", {})     # rows from a sample business (created for testing)
state.setdefault("lookup_tables", {})     # public lookups the owner asked for (email domain)
state.setdefault("salt", secrets.token_bytes(16))  # per-session: hashed IDs cannot be linked across sessions


def footer() -> None:
    st.divider()
    st.caption(S["statements"]["self_assessment"])
    st.caption(S["app"]["builder_credit"])


def is_shown(q: dict, answers: dict) -> bool:
    cond = q.get("show_if")
    return cond is None or answers.get(cond["q"]) in cond["in"]


def render_question(q: dict, key: str):
    help_text = q.get("help")
    if q["type"] == "ynd":
        labels = S["answers"]["ynd"]
        return st.radio(q["text"], list(labels), format_func=labels.get, key=key, index=None,
                        help=help_text, horizontal=True)
    if q["type"] == "text":
        return st.text_input(q["text"], key=key, help=help_text).strip() or None
    opts = q["options"]
    if q["type"] == "single":
        short = all(len(v) <= 14 for v in opts.values())
        return st.radio(q["text"], list(opts), format_func=opts.get, key=key, index=None, help=help_text,
                        horizontal=short)
    return st.multiselect(q["text"], list(opts), format_func=opts.get, key=key, help=help_text)


# ---------------------------------------------------------------- pages
def page_start() -> None:
    st.title(f"🛡️ {S['app']['name']}")
    st.subheader(S["app"]["tagline"])
    st.info("Preview: answer the questions (and optionally upload files), then open **Results**. It checks "
            "logins, Wi-Fi and remote access, updates, devices, and backups.")
    for key in ("privacy", "acceptable_use", "self_assessment"):
        st.markdown(f"**{key.replace('_', ' ').title()}.** {S['statements'][key]}")
    footer()


def load_sample_into_session() -> None:
    """Callback: fill answers and uploads from a sample business (runs before widgets render)."""
    name = state.get("sample_choice")
    biz = next((b for b in sample_businesses() if load_profile(b)["name"] == name), None)
    if biz is None:
        return
    a = load_sample(biz, salt=state["salt"])
    for key in [k for k in state.keys() if str(k).startswith("q_")]:
        del state[key]
    state["answers"] = dict(a.answers)
    for qid, val in a.answers.items():
        state[f"q_{qid}"] = val
    state["sample_tables"] = dict(a.tables)
    state["lookup_tables"] = {}
    state["sample_as_of"] = a.as_of
    state["mode"] = "Full Assessment"


def clear_session() -> None:
    for key in [k for k in state.keys() if str(k).startswith(("q_", "up_"))]:
        del state[key]
    state["answers"], state["uploaded_tables"], state["sample_tables"], state["lookup_tables"] = {}, {}, {}, {}
    state.pop("sample_as_of", None)
    state.pop("baseline", None)


def render_uploads() -> None:
    st.subheader("Files (optional)")
    st.caption("Upload any of the templates to check every account and device instead of relying on memory. "
               "Files are read in memory, names are replaced with labels straight away, and nothing is saved.")
    for table, title in TEMPLATE_TITLES.items():
        f = st.file_uploader(title, type=["csv", "xlsx"], key=f"up_{table}")
        if f is None:
            state["uploaded_tables"].pop(table, None)
            if table in state["sample_tables"]:
                st.caption(f"Using the sample business's {table} file ({len(state['sample_tables'][table])} rows).")
            continue
        res = ingest(table, f.getvalue(), f.name, state["salt"])
        for note in res.notes:
            st.caption(note)
        if res.ok:
            state["uploaded_tables"][table] = res.rows
            st.success(f"Read {len(res.rows)} rows. Names and addresses were replaced with labels.")
        else:
            state["uploaded_tables"].pop(table, None)
            st.error("This file was not used:\n\n" + "\n".join(f"- {e}" for e in res.errors))


def describe_email_check(row: dict) -> list[str]:
    """Plain-language summary of one email_domain_check row."""
    lines = [{
        "missing": "No DMARC record: anyone can send email that looks like it comes from you.",
        "none": "DMARC is set to watch only (p=none): forged emails sent in your name are still delivered.",
        "quarantine": "DMARC sends forged emails in your name to spam (p=quarantine). Good.",
        "reject": "DMARC blocks forged emails in your name (p=reject). Best setting.",
    }[row["dmarc_policy"]]]
    if str(row["spf_present"]) == "N":
        lines.append("No SPF record: there is no list of the services allowed to send your email.")
    elif row["spf_all_qualifier"] in ("+all", "?all"):
        lines.append(f"Your SPF record ends in {row['spf_all_qualifier']}, so it does not stop other senders.")
    else:
        lines.append(f"Your SPF record lists your senders and ends in {row['spf_all_qualifier']}. Good.")
    return lines


def render_email_check() -> None:
    st.subheader("Email domain check (optional)")
    st.caption(S["extensions"]["email_check_consent"])
    domain = state["answers"].get("bp_email_domain")
    if not domain:
        st.caption("Type your email domain under 'About your business' (the part after the @) to use this check.")
    elif st.button(f"Check {domain}", key="email_check_btn"):
        try:
            state["lookup_tables"]["email_domain_check"] = [check_email_domain(domain)]
        except LookupProblem as exc:
            state["lookup_tables"].pop("email_domain_check", None)
            st.warning(str(exc))
    rows = state["lookup_tables"].get("email_domain_check") or state["sample_tables"].get("email_domain_check")
    if rows:
        row = rows[0]
        st.markdown(f"**{row['domain']}** (checked {row['checked_on']}):\n\n"
                    + "\n".join(f"- {line}" for line in describe_email_check(row)))


def use_baseline_answers() -> None:
    """Callback: prefill today's questions with last time's answers (only codes that still exist)."""
    bl = state.get("baseline")
    if bl is None:
        return
    for key in [k for k in state.keys() if str(k).startswith("q_")]:
        del state[key]
    answers = usable_answers(bl)
    state["answers"] = dict(answers)
    for qid, val in answers.items():
        state[f"q_{qid}"] = val
    state["sample_tables"], state["lookup_tables"] = {}, {}
    state.pop("sample_as_of", None)
    if any(q["tier"] == "extended" and q["id"] in answers for q in S["questions"]):
        state["mode"] = "Full Assessment"


def render_progress(results, card) -> None:
    bl = state.get("baseline")
    if bl is None:
        return
    p = compare(bl, results, card)
    D = S["downloads"]
    st.subheader(D["progress_title"].format(date=bl.as_of.isoformat()))
    c1, c2, c3 = st.columns(3)
    c1.metric("Overall", card.overall if card.overall is not None else "-",
              delta=p.overall_change if p.overall_change is not None else None)
    c2.metric("Fixed since then", len(p.fixed))
    c3.metric("New findings", len(p.new))
    if p.tier_before and p.tier_now and p.tier_before != p.tier_now:
        st.caption(f"Rating: {S['results']['posture_tiers'][p.tier_before]} → "
                   f"{S['results']['posture_tiers'][p.tier_now]}")
    if p.fixed:
        st.markdown("**Fixed:** " + "; ".join(RULE_TITLES[i] for i in p.fixed))
    if p.new:
        st.markdown("**New:** " + "; ".join(RULE_TITLES[i] for i in p.new))
    if p.unchecked_now:
        st.caption(D["unchecked_now"].format(n=len(p.unchecked_now)))


def page_questionnaire() -> None:
    st.title("Questionnaire")
    with st.expander(S["downloads"]["continue_title"]):
        st.caption(S["downloads"]["continue_help"])
        up = st.file_uploader(S["downloads"]["results_json"], type=["json"], key="baseline_up")
        if up is not None:
            try:
                bl = load_baseline(up.getvalue())
            except BaselineProblem as exc:
                st.error(str(exc))
            else:
                state["baseline"] = bl
                st.success(f"Read your check-up from {bl.as_of.isoformat()}. Results will show what changed.")
                st.button("Start from those answers", on_click=use_baseline_answers)
    with st.expander("Try it with a sample business (created for testing)"):
        st.selectbox("Sample business", [load_profile(b)["name"] for b in sample_businesses()], key="sample_choice")
        c1, c2 = st.columns(2)
        c1.button("Fill in the answers and files", on_click=load_sample_into_session)
        c2.button("Clear everything", on_click=clear_session)
    mode = st.segmented_control("Path", ["Quick Check", "Full Assessment"], default="Quick Check", key="mode")
    tiers = {"core"} if mode != "Full Assessment" else {"core", "extended"}
    st.caption(S["app"]["dont_know_note"])

    answers = state["answers"]
    questions = [q for q in S["questions"] if q["tier"] in tiers]
    for section in S["sections"]:
        sq = [q for q in questions if q["section"] == section["id"]]
        with st.expander(section["title"], expanded=section["id"] == "profile"):
            st.caption(section["intro"])
            for q in sq:
                if not is_shown(q, answers):
                    answers.pop(q["id"], None)
                    continue
                val = render_question(q, key=f"q_{q['id']}")
                if val not in (None, []):
                    answers[q["id"]] = val
                else:
                    answers.pop(q["id"], None)

    shown = [q for q in questions if is_shown(q, answers)]
    done = sum(1 for q in shown if q["id"] in answers)
    st.progress(done / len(shown), text=S["app"]["progress"].format(current=done, total=len(shown)))
    if mode == "Full Assessment":
        render_uploads()
        render_email_check()
    if done:
        st.download_button("Download my answers (stays on your device)",
                           yaml.safe_dump(answers, sort_keys=False), file_name="neighborhoodshield_answers.yaml")
        st.info(f"When you are ready, open **Results** in the sidebar ({S['app']['finish']}).")
    footer()


def current_assessment() -> Assessment:
    tables = {**state["sample_tables"], **state["lookup_tables"], **state["uploaded_tables"]}
    return Assessment(answers=dict(state["answers"]), tables=tables, as_of=state.get("sample_as_of", date.today()))


def render_finding(r) -> None:
    rule = r.rule
    sev = rule.severity.value
    with st.expander(f"{SEV_ICON[sev]} {S['results']['severity'][sev]} · {rule.title}"):
        st.write(rule.finding_plain)
        st.markdown("**What to do**")
        for fx in rule.fixes:
            st.markdown(f"- {fx.action}  \n  _{S['results']['cost_tiers'][fx.cost_tier.value]} · about "
                        f"{fx.effort} · {fx.who.value.replace('_', ' ')}_")
        st.caption("Why we flagged this: " + "; ".join(r.evidence))
        st.caption(f"CIS Controls v8.1: {', '.join(rule.cis_safeguards)} · rule {rule.id}")


TIER_COLORS = {"exposed": "#B42318", "fragile": "#DC6803", "developing": "#CA8504", "resilient": "#3B7C0F"}
# Gauge bands match the tier thresholds in engine/score.py.
GAUGE_STEPS = [(0, EXPOSED_BELOW, "#FDE2E1"), (EXPOSED_BELOW, FRAGILE_BELOW, "#FEE9D6"),
               (FRAGILE_BELOW, DEVELOPING_BELOW, "#FEF3C7"), (DEVELOPING_BELOW, 100, "#DCFCE7")]


def _gauge_color(value: int) -> str:
    if value < EXPOSED_BELOW:
        return TIER_COLORS["exposed"]
    if value < FRAGILE_BELOW:
        return TIER_COLORS["fragile"]
    if value < DEVELOPING_BELOW:
        return TIER_COLORS["developing"]
    return TIER_COLORS["resilient"]


def gauge_figure(card) -> go.Figure:
    """Overall score plus one gauge per area, in a 2 x 3 grid."""
    R = S["results"]
    items = [(R["overall_label"], card.overall)] + [
        (R["area_short"].get(m.value, m.value.title()), ms.score) for m, ms in card.modules.items()]
    fig = go.Figure()
    for i, (label, value) in enumerate(items):
        row, col = divmod(i, 3)
        x0, x1 = col / 3 + 0.02, (col + 1) / 3 - 0.02
        y0, y1 = (0.60, 0.98) if row == 0 else (0.12, 0.50)
        text = f"<b>{label}</b>" if i == 0 else label
        # Labels are annotations under each gauge: Indicator titles get dropped on narrow (phone) screens.
        fig.add_annotation(text=text, showarrow=False, font={"size": 13}, x=(x0 + x1) / 2, y=y0 - 0.02,
                           xref="paper", yref="paper", yanchor="top")
        if value is None:
            fig.add_annotation(text=R["not_checked"], showarrow=False, font={"size": 12}, x=(x0 + x1) / 2,
                               y=(y0 + y1) / 2, xref="paper", yref="paper")
            continue
        fig.add_trace(go.Indicator(
            mode="gauge+number", value=value, domain={"x": [x0, x1], "y": [y0, y1]},
            number={"font": {"size": 26 if i == 0 else 22}},
            gauge={"axis": {"range": [0, 100], "showticklabels": False, "ticks": ""},
                   "bar": {"color": _gauge_color(value), "thickness": 0.35},
                   "steps": [{"range": [lo, hi], "color": c} for lo, hi, c in GAUGE_STEPS]}))
    fig.update_layout(height=360, margin={"t": 10, "b": 10, "l": 10, "r": 10})
    return fig


def render_dashboard(card) -> None:
    R = S["results"]
    if card.tier:
        color = TIER_COLORS[card.tier]
        st.markdown(
            f"<div style='border-left:6px solid {color};padding:0.6rem 1rem;background:{color}14;border-radius:4px'>"
            f"<div style='font-size:0.85rem;opacity:0.8'>Overall rating</div>"
            f"<div style='font-size:1.6rem;font-weight:700;color:{color}'>{R['posture_tiers'][card.tier]}</div>"
            f"<div>{R['posture_tier_help'][card.tier]}</div>"
            f"<div style='font-size:0.85rem;opacity:0.8;margin-top:0.3rem'>{card.reason}</div></div>",
            unsafe_allow_html=True)
    else:
        st.info(R["no_tier"])
    st.plotly_chart(gauge_figure(card), use_container_width=True, config={"displayModeBar": False})
    st.caption(R["score_help"])


def page_results() -> None:
    st.title("Results")
    a = current_assessment()
    if not a.answers and not a.tables:
        st.info("Answer some questions first (or try a sample business on the Questionnaire page).")
        footer()
        return
    if "sample_as_of" in state:
        st.caption(f"Sample business, checked as of {a.as_of.isoformat()}.")
    results = evaluate(a)
    card = score(results)
    fired = [r for r in results if r.fired]
    skipped = [r for r in results if r.status == "not_evaluated"]

    render_dashboard(card)
    render_progress(results, card)
    cols = st.columns(4)
    for col, sev in zip(cols, SEV_ORDER, strict=True):
        col.metric(f"{SEV_ICON[sev]} {S['results']['severity'][sev]}", sum(r.rule.severity.value == sev for r in fired))
    if not fired:
        st.success("No problems found in the checks we could run. Keep checking every three months.")
    titles = {s["id"]: s["title"] for s in S["sections"]}
    for module, ms in card.modules.items():
        found = [r for r in fired if r.rule.module == module]
        score_txt = f" · {ms.score}/100" if ms.score is not None else f" · {S['results']['not_checked']}"
        st.subheader(titles.get(module.value, module.value.title()) + score_txt)
        if ms.score is not None and not found:
            st.caption("No problems found in this area.")
        for r in found:
            render_finding(r)
    st.caption(f"{len(results) - len(skipped)} of {len(results)} checks could be run with what you provided.")
    if skipped:
        with st.expander(f"{len(skipped)} checks need more information"):
            st.caption("These need an answer you skipped or one of the optional files. They are not counted against you.")
            st.markdown("\n".join(f"- {r.rule.title}" for r in skipped))
    render_extras(a, results)
    st.info("Next: open **Planner** in the sidebar to see what a bad day could cost and what to fix first.")
    footer()


READINESS_LABEL = {"ready": "✅ Ready", "gap": "⚠️ Gap", "unknown": "❔ Not checked"}


def render_extras(a: Assessment, results) -> None:
    """Things to know (legal flags), cyber-insurance readiness, and How you compare."""
    flags = evaluate_legal_flags(a)
    if flags:
        st.subheader("Things to know")
        st.caption(S["extensions"]["not_legal_advice"])
        for f in flags:
            with st.expander(f"{f.title} ({f.jurisdiction})"):
                st.write(f.notice_plain)
                st.markdown("\n".join(f"- {x}" for x in f.what_to_do))
                st.caption(f.citation.replace("$", "\\$"))
    st.subheader("Cyber-insurance readiness")
    ins = load_insurance_controls()
    st.caption(S["extensions"]["insurance_intro"] + " " + ins.caveat)
    statuses = insurance_readiness(results)
    ready = sum(s.status == "ready" for s in statuses)
    st.markdown(f"**{ready} of {len(statuses)}** common insurer questions you could answer *yes* today.")
    st.dataframe(pd.DataFrame([{
        "Insurers ask": s.control.typical_application_question,
        "You today": READINESS_LABEL[s.status],
        "Why": ", ".join(RULE_TITLES[i] for i in s.gap_rules),
    } for s in statuses]), hide_index=True, use_container_width=True)
    comparisons = how_you_compare(a.answers)
    if comparisons:
        st.subheader("How you compare")
        st.caption(S["extensions"]["benchmark_intro"])
        qtext = {q["id"]: q["text"] for q in S["questions"]}
        for c in comparisons:
            with st.expander(qtext.get(c.question, c.question)):
                st.markdown("\n".join(f"- {s}" for s in c.sentences).replace("$", "\\$"))
                for note in c.caveats:
                    st.caption(note)


def money(x: float) -> str:
    return f"\\${x:,.0f}"


def days_txt(lo: float, hi: float) -> str:
    return f"{lo:g} to {hi:g}"


def render_plan_items(items, show_dollars: bool) -> None:
    P = S["planner"]
    for it in items:
        sev = it.severity.value
        gain = (f"{P['avoided']} {money(it.avoided_dollars)}" if show_dollars and it.avoided_dollars is not None
                else f"{P['avoided']} {it.avoided_days:.1f} days")
        tools = free_tools_for(it.rule_ids)
        tool_txt = ("  \nFree tool: " + ", ".join(f"[{t['name']}]({t['url']})" for t in tools)) if tools else ""
        st.markdown(f"{SEV_ICON[sev]} **{it.action}**  \n"
                    f"_{S['results']['cost_tiers'][it.cost_tier.value]} · about {it.effort} · "
                    f"{it.who.value.replace('_', ' ')} · {gain}_  \n"
                    f"<span style='font-size:0.85rem;opacity:0.75'>{P['why']}: {'; '.join(it.rule_titles)}</span>"
                    f"{tool_txt}", unsafe_allow_html=True)


def render_downloads(a: Assessment, results, card, plan) -> None:
    """Everything the owner can take away. Built in memory; nothing is kept on the server."""
    D = S["downloads"]
    st.subheader(D["title"])
    st.caption(D["intro"])
    c1, c2 = st.columns(2)
    c1.download_button(D["plan_pdf"], plan_pdf(plan, card, results, a.as_of, free_tools_by_rule()),
                       file_name="neighborhoodshield_30_day_plan.pdf", mime="application/pdf",
                       use_container_width=True)
    c2.download_button(D["bad_day_card"], bad_day_card_pdf(a.answers, a.as_of),
                       file_name="neighborhoodshield_bad_day_card.pdf", mime="application/pdf",
                       use_container_width=True)
    c3, c4 = st.columns(2)
    c3.download_button(D["results_json"], export_results(a.answers, results, card, a.as_of),
                       file_name=f"neighborhoodshield_results_{a.as_of.isoformat()}.json", mime="application/json",
                       use_container_width=True)
    c4.download_button(D["calendar"], build_ics(), file_name="neighborhoodshield_reminders.ics",
                       mime="text/calendar", use_container_width=True)
    st.caption(D["results_json_help"])


def page_planner() -> None:
    P = S["planner"]
    st.title("Planner")
    a = current_assessment()
    if not a.answers and not a.tables:
        st.info("Answer some questions first (or try a sample business on the Questionnaire page).")
        footer()
        return
    st.caption(P["intro"])
    base = Assumptions.from_answers(a.answers)
    opts = next(q for q in S["questions"] if q["id"] == "bp_critical_systems")["options"]
    c1, c2 = st.columns([1, 2])
    sales = c1.number_input(P["sales_label"], min_value=0, max_value=1_000_000, step=100,
                            value=int(base.daily_sales or 0), help=P["sales_help"])
    systems = c2.multiselect(P["systems_label"], list(opts), default=sorted(base.critical_systems),
                             format_func=opts.get)
    plan = build_plan(evaluate(a), Assumptions(daily_sales=sales or None, critical_systems=set(systems)))
    show_dollars = plan.assumptions.daily_sales is not None
    if not plan.exposures:
        st.success(P["empty"])
        footer()
        return
    if not show_dollars:
        st.info(P["no_sales"])

    top = plan.largest
    big = (f"{money(top.dollars_low)} to {money(top.dollars_high)}" if show_dollars
           else f"{days_txt(top.days_low, top.days_high)} {P['days_closed']}")
    st.markdown(f"<div style='border-left:6px solid #B42318;padding:0.6rem 1rem;background:#B4231814;"
                f"border-radius:4px'><div style='font-size:0.85rem;opacity:0.8'>{P['biggest']}</div>"
                f"<div style='font-size:1.3rem;font-weight:700'>{top.scenario.name}</div>"
                f"<div>{big.replace(chr(92), '')}</div></div>", unsafe_allow_html=True)

    st.subheader(P["if_happened"])
    flags = S["results"]["text_flags"]
    sensitive = set(a.answers.get("bp_sensitive_data") or []) - {"none"}
    for e in plan.exposures:
        line = f"{days_txt(e.days_low, e.days_high)} {P['days_closed']}"
        if show_dollars:
            line += f" · {money(e.dollars_low)} to {money(e.dollars_high)} ({P['lost_sales']})"
        with st.expander(f"{e.scenario.name}: {line.replace(chr(92), '')}"):
            st.write(e.scenario.description_plain)
            st.markdown(f"{line}  \n{P['recovery_cost']}: {money(e.scenario.recovery_cost_usd)}")
            st.caption(f"{P['why']}: " + "; ".join(r.rule.title for r in e.rules))
            for key in e.text_flags:
                if key == "notification_if_sensitive_data" and not sensitive:
                    continue
                st.caption("⚠️ " + flags[key].replace("$", "\\$"))
            st.caption(f"Estimate: {e.scenario.calibration_status}, reviewed {e.scenario.reviewed_on.isoformat()}.")
    with st.expander(P["how_estimated"]):
        st.write(P["method"])
        st.caption("Sources and working: docs/calibration_notes.md")

    st.subheader("Your 30-day plan")
    for key, items in (("this_week", plan.this_week), ("this_month", plan.this_month),
                       ("with_contractor", plan.with_contractor)):
        if not items:
            continue
        st.markdown(f"### {S['results']['plan_lists'][key]} ({len(items)})")
        st.caption(P["list_help"][key])
        render_plan_items(items, show_dollars)
    results = evaluate(a)
    render_downloads(a, results, score(results), plan)
    footer()


def page_catalog() -> None:
    st.title("Rule catalog")
    rules = load_rules()
    df = pd.DataFrame([{
        "id": r.id, "module": r.module.value, "title": r.title, "status": r.status, "severity": r.severity.value,
        "CIS v8.1 IG1": ", ".join(r.cis_safeguards), "evidence": r.evidence, "scenario": r.scenario,
    } for r in rules])
    c1, c2, c3 = st.columns(3)
    c1.metric("Rules", len(rules))
    ig1 = pd.read_csv(REFERENCE_DIR / "cis_v81_ig1_safeguards.csv", dtype=str)
    covered = {s for r in rules for s in r.cis_safeguards}
    c2.metric("IG1 safeguards covered", f"{len(covered & set(ig1.safeguard_id))} / {len(ig1)}")
    c3.metric("Disruption scenarios", len(load_scenarios()))

    counts = df.groupby(["module", "severity"]).size().reset_index(name="rules")
    fig = px.bar(counts, x="module", y="rules", color="severity", category_orders={"severity": SEV_ORDER},
                 color_discrete_map=SEV_COLORS, title="Rules by module and severity")
    fig.update_layout(legend_title_text="", margin=dict(t=50, b=10))
    st.plotly_chart(fig, use_container_width=True)
    st.dataframe(df, hide_index=True, use_container_width=True)
    footer()


def page_samples() -> None:
    st.title("Sample businesses")
    st.caption("Sample businesses created for testing, running real, dated software (end-of-life dates from endoflife.date, "
               "vulnerable products from the CISA KEV catalog). Expected findings are hand-labelled ground truth.")
    for biz in sorted(p for p in (SAMPLE_DIR / "businesses").iterdir() if p.is_dir()):
        prof = yaml.safe_load((biz / "profile.yaml").read_text(encoding="utf-8"))
        exp = yaml.safe_load((biz / "expected_findings.yaml").read_text(encoding="utf-8"))["expected_rule_ids"]
        with st.expander(f"{prof['name']} — {len(exp)} expected findings"):
            st.write(prof["story"])
            st.markdown("\n".join(f"- {w}" for w in prof["designed_weaknesses"]))
            by_mod = Counter(rid.split("-")[0] for rid in exp)
            st.caption("Expected by module: " + ", ".join(f"{k} {v}" for k, v in sorted(by_mod.items())))
    footer()


def page_extensions() -> None:
    st.title("Real-world data and extensions")
    st.caption("Extensions in docs/extensions.md. Every figure has a source and a date.")
    tabs = st.tabs(["How you compare", "Legal flags", "Insurance readiness", "Who to call", "Chicago partners"])
    with tabs[0]:
        st.caption(load_benchmark_links().principle)
        bm = pd.read_csv(REFERENCE_DIR / "smb_benchmarks.csv")
        st.dataframe(bm[["metric", "value_pct", "publisher", "fieldwork", "sample_size", "caveat"]],
                     hide_index=True, use_container_width=True)
    with tabs[1]:
        st.caption(S["extensions"]["not_legal_advice"])
        for f in load_legal_flags():
            with st.expander(f"{f.id} · {f.title} ({f.jurisdiction})"):
                st.write(f.notice_plain)
                st.markdown("\n".join(f"- {x}" for x in f.what_to_do))
                st.caption(f.citation.replace("$", "\\$"))  # stop Streamlit reading $ as math
    with tabs[2]:
        ins = load_insurance_controls()
        st.caption(ins.caveat)
        st.dataframe(pd.DataFrame([{"control": c.control, "insurer asks": c.typical_application_question,
                                    "gap if": ", ".join(c.gap_if_rules)} for c in ins.controls]),
                     hide_index=True, use_container_width=True)
    with tabs[3]:
        st.dataframe(pd.read_csv(REFERENCE_DIR / "incident_contacts_illinois.csv", dtype=str).fillna("")
                     [["organization", "purpose", "phone", "web_or_email"]], hide_index=True, use_container_width=True)
    with tabs[4]:
        ssa = pd.read_csv(REFERENCE_DIR / "chicago_ssa_partners.csv", dtype=str)
        st.caption(f"{len(ssa)} active Special Service Areas (City of Chicago list): workshop host prospects, not contacted.")
        st.dataframe(ssa[["ssa", "ssa_name", "service_provider"]], hide_index=True, use_container_width=True)
    footer()


PAGES = {"Start": page_start, "Questionnaire": page_questionnaire, "Results": page_results, "Planner": page_planner,
         "Rule catalog": page_catalog, "Sample businesses": page_samples,
         "Real-world data": page_extensions}
choice = st.sidebar.radio("Go to", list(PAGES))
st.sidebar.caption(S["statements"]["privacy"])
PAGES[choice]()
