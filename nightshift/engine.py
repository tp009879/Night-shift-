"""Runs the scan: read logs, run every rule, collect the results.

This file must never touch the answer key. tests/test_isolation.py checks that.
"""

from collections import Counter

from . import mitre
from .alerts import pick_evidence
from .config import rule_settings
from .event import LOGIN_FAILURE, LOGIN_SUCCESS
from .geo import in_networks
from .parsers import fingerprint, read_logs
from .rules import ALL_RULES


def scan(logs_path, config, locations):
    """Scan a folder of logs. Returns plain data that can be saved as JSON."""
    events, reports = read_logs(logs_path, config["parser"]["syslog_year"])
    alerts, rules = run_rules(events, config, locations)
    limit = config["alerts"]["max_evidence_lines"]
    alert_data = [alert_to_data(number, alert, limit) for number, alert in enumerate(alerts, start=1)]
    return {
        "logs_fingerprint": fingerprint(logs_path),
        "files": [vars(report) for report in reports],
        "period": {"start": events[0].time.isoformat(), "end": events[-1].time.isoformat()} if events else None,
        "totals": {kind: sum(e.kind == kind for e in events) for kind in (LOGIN_SUCCESS, LOGIN_FAILURE)},
        "failures_per_hour": failures_per_hour(events),
        "rules": rules,
        "alerts": alert_data,
        "attackers": describe_attackers(alert_data, events, locations, config["company"]["networks"]),
    }


def run_rules(events, config, locations):
    """Run each enabled rule. Returns (alerts in time order, a status per rule)."""
    alerts, statuses = [], []
    for rule in ALL_RULES:
        settings = rule_settings(config, rule.ID)
        status = "off"
        if settings["enabled"]:
            try:
                alerts.extend(rule.detect(events, settings, locations))
                status = "on"
            except NotImplementedError:
                status = "not written yet"
        statuses.append({"id": rule.ID, "title": rule.TITLE, "status": status})
    alerts.sort(key=lambda a: (a.start, a.rule, a.title))
    return alerts, statuses


def alert_to_data(number, alert, evidence_limit):
    evidence, total = pick_evidence(alert, evidence_limit)
    return {
        "id": f"NS-{number:03d}",
        "rule": alert.rule,
        "title": alert.title,
        "severity": alert.severity,
        "start": alert.start.isoformat(),
        "end": alert.end.isoformat(),
        "explanation": alert.explanation,
        "next_step": alert.next_step,
        "mitre": [mitre.describe(technique) for technique in alert.mitre],
        "source_ips": alert.source_ips,
        "users": alert.users,
        "hosts": sorted({e.host for e in alert.events}),
        "evidence": [{"file": e.file, "line": e.line_number, "text": e.raw[:600]} for e in evidence],
        "evidence_total": total,
    }


def failures_per_hour(events):
    """{"2026-11-02T00": 12, ...} for the timeline."""
    counts = Counter(f"{e.time:%Y-%m-%dT%H}" for e in events if e.kind == LOGIN_FAILURE)
    return dict(sorted(counts.items()))


SEVERITY_POINTS = {"critical": 8, "high": 4, "medium": 2, "low": 1}


def describe_attackers(alerts, events, locations, company_networks):
    """Every suspect address, worst first. Points come from alert severity."""
    points, seen_in = Counter(), {}
    for alert in alerts:
        for ip in alert["source_ips"]:
            points[ip] += SEVERITY_POINTS[alert["severity"]]
            seen_in.setdefault(ip, []).append(alert["id"])
    failures = Counter(e.ip for e in events if e.kind == LOGIN_FAILURE and e.ip in points)
    successes = Counter(e.ip for e in events if e.kind == LOGIN_SUCCESS and e.ip in points)
    ranked = sorted(points, key=lambda ip: (-points[ip], -failures[ip], ip))
    return [{
        "ip": ip,
        "location": str(locations.find(ip) or "Unknown location"),
        "inside_company": in_networks(ip, company_networks),
        "points": points[ip],
        "failures": failures[ip],
        "successes": successes[ip],
        "alerts": seen_in[ip],
    } for ip in ranked]
