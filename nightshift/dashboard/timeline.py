"""The timeline, drawn as a building at night.

Each row is one night, running from noon to noon, so midnight sits in the middle
and a single night's trouble stays together. Each hour is a window. Blue windows
show failed logins. A lit window means an alert started in that hour.

It is an ordinary HTML table, so screen readers can use it too.
"""

from datetime import datetime, timedelta

from ..alerts import SEVERITIES, plural
from ..safe_text import element

NOON = timedelta(hours=12)
MAX_NIGHTS = 31
# Fewest failed logins in an hour for each shade of blue.
SHADES = [(50, "s4"), (15, "s3"), (5, "s2"), (1, "s1"), (0, "s0")]


def build_timeline(scan):
    if not scan["period"]:
        return element("section", element("h2", "Night by night"), element("p", "There were no logins to show."), id="nights")

    start, end = (datetime.fromisoformat(scan["period"][key]) for key in ("start", "end"))
    alerts_by_hour = {}
    for alert in scan["alerts"]:
        alerts_by_hour.setdefault(alert["start"][:13], []).append(alert)

    first_night, last_night = (start - NOON).date(), (end - NOON).date()
    all_nights = [first_night + timedelta(days=i) for i in range((last_night - first_night).days + 1)]
    nights = all_nights[-MAX_NIGHTS:]
    hours = element("tr", element("td"), *[element("th", text, colspan=6, scope="colgroup")
                                           for text in ("Noon", "6 pm", "Midnight", "6 am")])
    rows = [night_row(night, start, end, scan["failures_per_hour"], alerts_by_hour) for night in nights]
    cut = f" Only the last {MAX_NIGHTS} nights are shown." if len(all_nights) > MAX_NIGHTS else ""
    return element(
        "section",
        element("h2", "Night by night"),
        element("p", "Each row is one night, noon to noon. A lit window is an hour when an alert started. "
                     f"Tap it to jump to the alert.{cut}", class_="quiet"),
        element("table", element("caption", "Failed logins and alerts for every hour", class_="hidden-text"),
                element("thead", hours), element("tbody", *rows), class_="building"),
        legend(),
        id="nights",
    )


def night_row(night, start, end, failures, alerts_by_hour):
    cells = []
    evening = datetime(night.year, night.month, night.day, tzinfo=start.tzinfo) + NOON
    for step in range(24):
        hour = evening + timedelta(hours=step)
        if hour + timedelta(hours=1) <= start or hour > end:
            cells.append(element("td", class_="outside"))
            continue
        key = f"{hour:%Y-%m-%dT%H}"
        cells.append(window(hour, failures.get(key, 0), alerts_by_hour.get(key, [])))
    return element("tr", element("th", f"{night:%a} {night.day}", scope="row"), *cells)


def window(hour, failed, alerts):
    label = f"{hour:%a} {hour.day} {hour:%b} {hour:%H}:00, {plural(failed, 'failed login')}"
    shade = next(name for least, name in SHADES if failed >= least)
    if not alerts:
        return element("td", element("span", label, class_="hidden-text"), class_=shade, title=label)
    alerts = sorted(alerts, key=lambda a: SEVERITIES.index(a["severity"]))
    label += ", " + plural(len(alerts), "alert") + ": " + "; ".join(a["title"] for a in alerts)
    return element(
        "td",
        element("a", element("span", str(len(alerts))), href=f"#{alerts[0]['id']}", class_=f"lit {alerts[0]['severity']}",
                title=label, aria_label=label),
        class_=shade,
    )


def legend():
    shades = [("s0", "0"), ("s1", "1+"), ("s2", "5+"), ("s3", "15+"), ("s4", "50+")]
    return element(
        "div",
        element("p", element("span", "Failed logins an hour", class_="key-title"),
                *[element("span", element("span", class_=f"swatch {name}"), text, class_="key") for name, text in shades]),
        element("p", element("span", "Alerts", class_="key-title"),
                *[element("span", element("span", class_=f"pane {name}"), name.capitalize(), class_="key")
                  for name in ("medium", "high", "critical")]),
        class_="legend",
    )
