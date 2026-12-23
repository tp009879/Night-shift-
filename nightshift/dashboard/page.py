"""Puts the dashboard page together.

Every tag is made by element(), which escapes whatever it is given. Please do not
build HTML with f-strings here, or that protection is lost.
"""

import base64
import hashlib
from datetime import datetime
from pathlib import Path

from ..alerts import SEVERITIES, plural
from ..safe_text import Html, element, join
from .timeline import build_timeline

HERE = Path(__file__).parent
TOP_ATTACKERS = 10


def build_dashboard(scan, card=None):
    """Return the whole page as text. `card` is the scorecard, if there is one."""
    style = load_style()
    verdicts = card["verdicts"] if card else {}
    head = element(
        "head",
        element("meta", charset="utf-8"),
        element("meta", http_equiv="Content-Security-Policy", content=content_policy(style)),
        element("meta", name="viewport", content="width=device-width, initial-scale=1"),
        element("meta", name="referrer", content="no-referrer"),
        element("meta", name="color-scheme", content="dark"),
        element("title", "NightShift report"),
        element("style", style),
    )
    body = element(
        "body",
        element("header", element("p", "NightShift", class_="name"), headline(scan), navigation()),
        element(
            "main",
            build_timeline(scan),
            element("div",
                    alert_section(scan["alerts"], verdicts),
                    element("div", attacker_section(scan["attackers"]), score_section(card),
                            health_section(scan["files"]), class_="side"),
                    class_="columns"),
        ),
        element("footer", element("p", "NightShift only reads logs. The demo company, its people and its "
                                       "addresses are invented. All times are UTC.")),
    )
    return "<!DOCTYPE html>\n" + element("html", head, body, lang="en") + "\n"


def load_style():
    """The stylesheet with the fonts packed inside it."""
    css = (HERE / "style.css").read_text(encoding="utf-8")
    for font in sorted((HERE / "fonts").glob("*.woff2")):
        packed = base64.b64encode(font.read_bytes()).decode("ascii")
        css = css.replace(f"url({font.name})", f"url(data:font/woff2;base64,{packed})")
    return Html(css)


def content_policy(style):
    """Tells the browser to refuse everything except our own stylesheet and fonts.

    There is no script permission at all. If escaping ever had a hole in it, the
    injected script still would not run.
    """
    fingerprint = base64.b64encode(hashlib.sha256(style.encode("utf-8")).digest()).decode("ascii")
    return (f"default-src 'none'; style-src 'sha256-{fingerprint}'; font-src data:; "
            f"base-uri 'none'; form-action 'none'")


# ------------------------------------------------------------------- header

def headline(scan):
    alerts, lines = scan["alerts"], sum(f["lines"] for f in scan["files"])
    read = f"NightShift read {plural(lines, 'log line')} from {plural(len(scan['files']), 'file')}"
    if not alerts:
        return join([element("h1", "Nothing suspicious found."),
                     element("p", f"{read} and raised no alerts.", class_="intro")])
    worst = next(s for s in SEVERITIES if any(a["severity"] == s for a in alerts))
    count = sum(a["severity"] == worst for a in alerts)
    start, end = (datetime.fromisoformat(scan["period"][k]) for k in ("start", "end"))
    days = max(1, round((end - start).total_seconds() / 86400))
    return join([
        element("h1", f"{plural(count, f'{worst} alert')} in {plural(days, 'day')} of logins."),
        element("p", f"{read} and raised {plural(len(alerts), 'alert')} in total. "
                     f"Start with the {worst} ones.", class_="intro"),
    ])


def navigation():
    links = [("Nights", "#nights"), ("Alerts", "#alerts"), ("Attackers", "#attackers"), ("Scorecard", "#scorecard")]
    return element("nav", *[element("a", text, href=target) for text, target in links], aria_label="Sections")


# ------------------------------------------------------------------- alerts

def alert_section(alerts, verdicts):
    ordered = sorted(alerts, key=lambda a: (SEVERITIES.index(a["severity"]), a["start"]))
    present = [s for s in SEVERITIES if any(a["severity"] == s for a in alerts)]
    choices = [("all", f"All {len(alerts)}")]
    choices += [(s, f"{s.capitalize()} {sum(a['severity'] == s for a in alerts)}") for s in present]
    filters = [element("label", element("input", type="radio", name="show", id=f"show-{key}", checked=(key == "all")),
                       element("span", text)) for key, text in choices]
    return element(
        "section",
        element("h2", "Alerts"),
        element("fieldset", element("legend", "Show alerts by severity", class_="hidden-text"), *filters, class_="filters")
        if alerts else element("p", "No alerts."),
        *[alert_card(a, verdicts.get(a["id"])) for a in ordered],
        id="alerts",
    )


def alert_card(alert, verdict):
    start = datetime.fromisoformat(alert["start"])
    hidden_lines = alert["evidence_total"] - len(alert["evidence"])
    evidence_title = plural(alert["evidence_total"], "log line")
    if hidden_lines:
        evidence_title += f", showing the {len(alert['evidence'])} most useful"
    return element(
        "details",
        element("summary",
                element("span", class_=f"pane {alert['severity']}", aria_hidden="true"),
                element("span", alert["title"], class_="title"),
                element("span", f"{alert['severity'].capitalize()}, {start:%a} {start.day} {start:%b} {start:%H:%M}",
                        class_="meta")),
        element(
            "div",
            element("h4", "What happened"), element("p", alert["explanation"]),
            element("h4", "What to do next"), element("p", alert["next_step"]),
            element("h4", "Evidence"), element("p", evidence_title, class_="quiet"),
            element("ol", *[element("li", element("span", f"{e['file']}, line {e['line']}", class_="where"),
                                    element("code", e["text"])) for e in alert["evidence"]], class_="evidence"),
            element("h4", "MITRE ATT&CK"),
            element("ul", *[element("li", element("a", f"{m['id']} {m['name']}", href=m["url"], rel="noreferrer noopener"),
                                    element("span", m["tactics"], class_="quiet")) for m in alert["mitre"]], class_="mitre"),
            verdict_note(verdict),
            element("p", f"{alert['id']}. Accounts: {', '.join(alert['users'][:12]) or 'none'}"
                         f"{' and more' if len(alert['users']) > 12 else ''}. "
                         f"Computers: {', '.join(alert['hosts'][:12])}.", class_="quiet"),
            class_="body"),
        id=alert["id"],
        class_=f"alert {alert['severity']}",
    )


def verdict_note(verdict):
    if not verdict:
        return Html("")
    label = {"caught": "This was a real attack.", "side alert": "This was part of a real attack.",
             "false alarm": "This was a false alarm."}[verdict["verdict"]]
    return join([element("h4", "What the answer key says"), element("p", f"{label} {verdict['why']}")])


# ---------------------------------------------------------------- attackers

def attacker_section(attackers):
    if not attackers:
        return element("section", element("h2", "Top attacking IPs"), element("p", "No suspicious addresses."), id="attackers")
    shown = attackers[:TOP_ATTACKERS]
    most = max(a["failures"] for a in shown) or 1
    rows = []
    for attacker in shown:
        place = "Company address, " * attacker["inside_company"] + attacker["location"]
        rows.append(element(
            "tr",
            element("th", element("span", attacker["ip"], class_="ip"), element("span", place, class_="quiet"), scope="row"),
            element("td", element("span", f"{attacker['failures']:,}", class_="number"), bar(attacker["failures"] / most)),
            element("td", "Yes" if attacker["successes"] else "No"),
            element("td", *[element("a", alert_id.removeprefix("NS-"), href=f"#{alert_id}", aria_label=f"Alert {alert_id}")
                            for alert_id in attacker["alerts"][:4]], class_="links"),
        ))
    more = len(attackers) - len(shown)
    return element(
        "section",
        element("h2", "Top attacking IPs"),
        element("p", "The most serious alerts come first."
                     + (f" {plural(more, 'more address', 'more addresses')} not shown." if more else ""), class_="quiet"),
        element("table",
                element("thead", element("tr", *[element("th", t, scope="col") for t in
                                                 ("Address", "Failed logins", "Got in", "Alerts")])),
                element("tbody", *rows), class_="attackers"),
        id="attackers",
    )


def bar(share):
    width = max(1, round(share * 100)) if share else 0
    return element("svg", element("rect", width=width, height=4, rx=1), viewBox="0 0 100 4",
                   preserveAspectRatio="none", class_="bar", aria_hidden="true")


# ---------------------------------------------------------------- scorecard

def score_section(card):
    title = element("h2", "Scorecard")
    if not card:
        return element("section", title, element(
            "p", "There is no scorecard for this scan. Scores need simulated logs with an answer key. "
                 "Run the demo command to see one."), id="scorecard")
    totals = card["totals"]
    rows = [score_row(rule) for rule in card["rules"]]
    styles = [f"{style} {count['caught']} of {count['hidden']}" for style, count in card["by_style"].items() if count["hidden"]]
    return element(
        "section", title,
        element("p", f"NightShift caught {totals['caught']} of {totals['hidden']} attack steps hidden in these logs. "
                     f"{totals['false_alarms']} of its {plural(totals['alerts'], 'alert')} were false alarms."),
        element("p", element("span", element("span", class_="step caught"), "Caught", class_="key"),
                element("span", element("span", class_="step"), "Missed", class_="key"), class_="legend"),
        element("ul", *rows, class_="rules"),
        element("p", f"By attacker style: {', '.join(styles)}. An attack can have several steps. For example, a break-in "
                     f"is the guessing, then the login that worked.", class_="quiet"),
        element("details", element("summary", f"What it missed ({len(card['missed'])})"),
                element("ul", *[element("li", m["story"], element("span", f"{m['style'].capitalize()}. Expected rule: "
                                                                          f"{m['rule'].replace('_', ' ')}", class_="quiet"))
                                for m in card["missed"]]), class_="more") if card["missed"] else "",
        id="scorecard",
    )


def score_row(rule):
    if rule["status"] != "on":
        return element("li", element("span", rule["title"], class_="rule"),
                       element("span", "Turned off" if rule["status"] == "off" else "Not written yet", class_="quiet"))
    steps = [element("span", class_="step caught")] * rule["caught"] + [element("span", class_="step")] * rule["missed"]
    return element(
        "li",
        element("span", rule["title"], class_="rule"),
        element("span", *steps, class_="steps", aria_hidden="true"),
        element("span", f"{rule['caught']} of {rule['hidden']} caught, {plural(rule['false_alarms'], 'false alarm')}",
                class_="quiet"),
    )


# --------------------------------------------------------------- log health

def health_section(files):
    rows = [element("tr", element("th", f["file"], scope="row"),
                    *[element("td", f"{f[key]:,}") for key in ("lines", "used", "bad")]) for f in files]
    return element(
        "section",
        element("h2", "Log files read"),
        element("table",
                element("thead", element("tr", *[element("th", t, scope="col") for t in ("File", "Lines", "Used", "Broken")])),
                element("tbody", *rows), class_="health"),
        element("p", "Used means the line was about a login or an account. Broken lines were counted and skipped.", class_="quiet"),
        id="health",
    )
