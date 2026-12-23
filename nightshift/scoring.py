"""Marks the detector's work against the answer key.

This is the only part of NightShift that opens the answer key, and it runs after
the scan is finished and saved. Nothing here can change an alert.

Words used in the scorecard:
    caught       a hidden attack that the right rule raised an alert for
    missed       a hidden attack that the right rule said nothing about
    false alarm  an alert that points at innocent activity
    side alert   an alert about a real attack, but from a rule we did not expect.
                 Example: a break-in from Osaka also looks like impossible travel.
                 It is not a false alarm, and it earns no credit either.
"""

from datetime import datetime, timedelta

# Clocks and attack edges are fuzzy, so allow a little slack when comparing times.
SLACK = timedelta(minutes=5)

STYLES = ["loud", "moderate", "stealthy"]


def score(scan_result, answer_key):
    """Compare a saved scan with the answer key. Returns plain data for JSON."""
    alerts = scan_result["alerts"]
    active = [r["id"] for r in scan_result["rules"] if r["status"] == "on"]
    goals = [{**goal, "attack": attack} for attack in answer_key["attacks"] for goal in attack["expected"]]
    counted_goals = [g for g in goals if g["rule"] in active]

    for goal in goals:
        goal["caught_by"] = [a["id"] for a in alerts if a["rule"] == goal["rule"] and same_incident(a, goal)]

    verdicts = {a["id"]: judge(a, goals, answer_key["decoys"]) for a in alerts}
    rules = []
    for rule in scan_result["rules"]:
        mine = [g for g in goals if g["rule"] == rule["id"]]
        own_verdicts = [verdicts[a["id"]]["verdict"] for a in alerts if a["rule"] == rule["id"]]
        rules.append({
            **rule,
            "hidden": len(mine),
            "caught": sum(bool(g["caught_by"]) for g in mine),
            "missed": sum(not g["caught_by"] for g in mine),
            "false_alarms": own_verdicts.count("false alarm"),
            "side_alerts": own_verdicts.count("side alert"),
            "alerts": len(own_verdicts),
        })

    counted = [r for r in rules if r["status"] == "on"]
    totals = {key: sum(r[key] for r in counted)
              for key in ("hidden", "caught", "missed", "false_alarms", "side_alerts", "alerts")}
    return {
        "seed": answer_key["seed"],
        "days": answer_key["days"],
        "rules": rules,
        "totals": totals,
        "catch_rate": ratio(totals["caught"], totals["hidden"]),
        "real_alert_rate": ratio(totals["alerts"] - totals["false_alarms"], totals["alerts"]),
        "by_style": {style: count_style(counted_goals, style) for style in STYLES},
        "missed": [{
            "rule": g["rule"], "attack": g["attack"]["id"], "style": g["attack"]["style"],
            "story": g["attack"]["story"], "start": g["start"],
        } for g in counted_goals if not g["caught_by"]],
        "verdicts": verdicts,
    }


def judge(alert, goals, decoys):
    """Decide what one alert was worth."""
    expected = [g for g in goals if g["rule"] == alert["rule"] and same_incident(alert, g)]
    if expected:
        return {"verdict": "caught", "why": expected[0]["attack"]["story"], "attack": expected[0]["attack"]["id"]}
    related = [g for g in goals if same_incident(alert, g)]
    if related:
        return {"verdict": "side alert", "why": related[0]["attack"]["story"], "attack": related[0]["attack"]["id"]}
    innocent = [d for d in decoys if same_incident(alert, d)]
    why = innocent[0]["story"] if innocent else "Ordinary activity that looked suspicious."
    return {"verdict": "false alarm", "why": why, "attack": None}


def same_incident(alert, record):
    """Do these overlap in time and involve the same address (or account)?

    If both name addresses, the addresses must match. Otherwise a colleague's typo
    during an attack on that colleague would count as catching the attacker.
    """
    starts, ends = parse(record["start"]) - SLACK, parse(record["end"]) + SLACK
    if parse(alert["end"]) < starts or parse(alert["start"]) > ends:
        return False
    if alert["source_ips"] and record["ips"]:
        return bool(set(alert["source_ips"]) & set(record["ips"]))
    return bool(set(alert["users"]) & {u.lower() for u in record["users"]})


def count_style(goals, style):
    mine = [g for g in goals if g["attack"]["style"] == style]
    return {"hidden": len(mine), "caught": sum(bool(g["caught_by"]) for g in mine)}


def parse(text):
    return datetime.fromisoformat(text)


def ratio(part, whole):
    return round(part / whole, 3) if whole else None


def as_text(card):
    """The scorecard as a table for the terminal."""
    lines = [f"{'Rule':<30}{'Hidden':>7}{'Caught':>8}{'Missed':>8}{'False alarms':>14}{'Side alerts':>13}"]
    columns = (("hidden", 7), ("caught", 8), ("missed", 8), ("false_alarms", 14), ("side_alerts", 13))
    for rule in card["rules"]:
        if rule["status"] == "on":
            lines.append(f"{rule['title']:<30}" + "".join(f"{rule[key]:>{width}}" for key, width in columns))
        else:
            lines.append(f"{rule['title']:<30}  ({rule['status']}, not counted)")
    lines.append(f"{'Total':<30}" + "".join(f"{card['totals'][key]:>{width}}" for key, width in columns))
    return "\n".join(lines)
