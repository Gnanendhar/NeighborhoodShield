"""Check-up reminders as one calendar file (.ics, RFC 5545), built with the standard library.

Works with Google Calendar, Outlook and Apple Calendar. Nothing is stored and
there are no accounts: the file is generated in memory and downloaded.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta


@dataclass(frozen=True)
class Reminder:
    key: str
    title: str
    details: str
    first_in_days: int
    every_months: int | None   # None: a one-off reminder
    why_rules: tuple[str, ...] = ()


REMINDERS = (
    Reminder("recheck", "NeighborhoodShield: 30-day re-check",
             "Run the Quick Check again and upload last month's results file to see what improved.", 30, None),
    Reminder("restore_test", "Test one backup restore",
             "Pick one important file, restore it from the backup to a new folder, and open it (CIS 11.1).", 90, 3,
             ("BKP-003",)),
    Reminder("access_review", "Check who still has logins",
             "Go through email, register, bank and booking accounts and turn off anyone who has left (CIS 5.3, 6.2).",
             90, 3, ("IAM-003", "IAM-004")),
    Reminder("router_update", "Update the router",
             "Log in to the router and install any update; change the admin password if it is still the default (CIS 12.1).",
             180, 6, ("NET-005", "NET-006")),
)


def _esc(text: str) -> str:
    """Escape a TEXT value (RFC 5545 section 3.3.11)."""
    return text.replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace("\n", "\\n")


def _fold(line: str) -> str:
    """Fold lines longer than 75 octets (RFC 5545 section 3.1)."""
    out, cur = [], ""
    for ch in line:
        if len((cur + ch).encode("utf-8")) > 75:
            out.append(cur)
            cur = " " + ch
        else:
            cur += ch
    out.append(cur)
    return "\r\n".join(out)


def build_ics(start: date | None = None, now: datetime | None = None) -> bytes:
    """All reminders as all-day events starting from ``start`` (default: today)."""
    start = start or date.today()
    stamp = (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//NeighborhoodShield//Check-up reminders//EN",
             "CALSCALE:GREGORIAN", "METHOD:PUBLISH"]
    for r in REMINDERS:
        day = start + timedelta(days=r.first_in_days)
        uid = hashlib.sha256(f"{r.key}-{start.isoformat()}".encode()).hexdigest()[:24]
        lines += ["BEGIN:VEVENT", f"UID:{uid}@neighborhoodshield", f"DTSTAMP:{stamp}",
                  f"DTSTART;VALUE=DATE:{day:%Y%m%d}", f"DTEND;VALUE=DATE:{day + timedelta(days=1):%Y%m%d}",
                  f"SUMMARY:{_esc(r.title)}", f"DESCRIPTION:{_esc(r.details)}", "TRANSP:TRANSPARENT"]
        if r.every_months:
            lines.append(f"RRULE:FREQ=MONTHLY;INTERVAL={r.every_months}")
        lines += ["BEGIN:VALARM", "ACTION:DISPLAY", f"DESCRIPTION:{_esc(r.title)}", "TRIGGER:-PT15H", "END:VALARM",
                  "END:VEVENT"]
    lines.append("END:VCALENDAR")
    return ("\r\n".join(_fold(x) for x in lines) + "\r\n").encode("utf-8")
