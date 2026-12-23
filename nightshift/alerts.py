"""What an alert looks like, and helpers for writing its plain-English text."""

from dataclasses import dataclass
from datetime import datetime

from .event import Event

SEVERITIES = ["critical", "high", "medium", "low"]     # worst first


@dataclass
class Alert:
    rule: str                       # the rule's ID, such as "brute_force"
    title: str                      # one short line
    severity: str                   # one of SEVERITIES
    explanation: str                # what happened, in plain English
    next_step: str                  # what a person should do about it
    mitre: list[str]                # ATT&CK technique IDs, best match first
    events: list[Event]             # every event behind the alert
    source_ips: list[str]           # addresses we suspect, not every address seen
    users: list[str]                # accounts involved
    key_events: list[Event] | None = None   # evidence that must always be shown

    @property
    def start(self) -> datetime:
        return min(e.time for e in self.events)

    @property
    def end(self) -> datetime:
        return max(e.time for e in self.events)


def pick_evidence(alert, limit):
    """Choose which log lines to show: key ones, then the first and last few."""
    lines = {}
    for event in sorted(alert.events, key=lambda e: (e.time, e.file, e.line_number)):
        lines.setdefault((event.file, event.line_number), event)
    important = [(e.file, e.line_number) for e in alert.key_events or []]
    order = list(lines)
    first_and_last = [place for pair in zip(order, reversed(order)) for place in pair]
    chosen = set(list(dict.fromkeys(important + first_and_last))[:limit])
    return [lines[place] for place in order if place in chosen], len(lines)


# --------------------------------------------------------------- wording

def plural(number, word, many=None):
    return f"{number:,} {word}" if number == 1 else f"{number:,} {many or word + 's'}"


def name_list(names, limit=3):
    """"a, b, c and 4 others". Long names are cut because attackers choose them."""
    names = [short(name) for name in dict.fromkeys(names)]
    if len(names) > limit:
        return ", ".join(names[:limit]) + f" and {plural(len(names) - limit, 'other')}"
    if len(names) > 1:
        return ", ".join(names[:-1]) + " and " + names[-1]
    return names[0] if names else "(unknown)"


def short(name, limit=48):
    if not name:
        return "(blank name)"
    return name if len(name) <= limit else name[:limit - 1] + "\u2026"


def duration(delta):
    seconds = round(delta.total_seconds())
    if seconds < 90:
        return plural(seconds, "second")
    if seconds < 90 * 60:
        return plural(round(seconds / 60), "minute")
    if seconds < 36 * 3600:
        return plural(round(seconds / 3600), "hour")
    return plural(round(seconds / 86400), "day")


def when(time):
    return f"{time:%a} {time.day} {time:%b} at {time:%H:%M} UTC"
