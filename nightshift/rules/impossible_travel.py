"""Rule 4: impossible travel.

The same account logs in from two places too far apart for the time between
them. Either the person can teleport or two people are using the account.
"""

from collections import Counter
from datetime import timedelta

from ..alerts import Alert, duration, plural, when
from ..event import LOGIN_SUCCESS
from ..geo import distance_km, in_networks
from .common import group_by

ID = "impossible_travel"
TITLE = "Impossible travel"

# Someone sharing an account can bounce back and forth all day. Make that one alert.
SAME_CASE = timedelta(hours=24)


def detect(events, settings, locations):
    logins = [e for e in events
              if e.kind == LOGIN_SUCCESS and e.ip and locations.find(e.ip)
              and not in_networks(e.ip, settings["ignore_networks"])]

    for user, history in group_by(logins, lambda e: e.user).items():
        cases = []
        for before, after in zip(history, history[1:]):
            if not is_impossible(before, after, settings, locations):
                continue
            if cases and before.time - cases[-1][-1][1].time <= SAME_CASE:
                cases[-1].append((before, after))
            else:
                cases.append([(before, after)])
        usual_city = Counter(locations.find(e.ip).city for e in history).most_common(1)[0][0]
        for hops in cases:
            yield make_alert(user, hops, usual_city, locations)


def is_impossible(before, after, settings, locations):
    distance = distance_km(locations.find(before.ip), locations.find(after.ip))
    if distance < settings["min_distance_km"]:
        return False
    hours = (after.time - before.time).total_seconds() / 3600
    # Comparing this way round avoids dividing by zero when times are equal.
    return distance > settings["max_speed_kmh"] * hours


def make_alert(user, hops, usual_city, locations):
    before, after = hops[0]
    here, there = locations.find(before.ip), locations.find(after.ip)
    gap = after.time - before.time
    events = list(dict.fromkeys(e for hop in hops for e in hop))
    # The odd one out is whichever address is not in the person's usual city.
    suspects = sorted({e.ip for e in events if locations.find(e.ip).city != usual_city}) or [after.ip]
    distance, hours = distance_km(here, there), gap.total_seconds() / 3600
    speed = f"about {distance / hours:,.0f} km/h" if hours * 20_000 > distance else "far more than any aircraft can do"
    again = "" if len(hops) == 1 else f" The same thing happened {plural(len(hops) - 1, 'more time')} within a day."
    return Alert(
        rule=ID,
        title=f"{user} was in {here.city} and {there.city} {duration(gap)} apart",
        severity="high",
        explanation=(
            f"{user} logged in from {here} ({before.ip}) {when(before.time)}, then from {there} ({after.ip}) "
            f"{duration(gap)} later. Those cities are {distance:,.0f} km apart, so the trip would need "
            f"{speed}. A passenger jet does about 900 km/h.{again} Someone else may have this person's password, "
            f"or they may be using a VPN that makes them appear to be elsewhere."
        ),
        next_step=(
            f"Ask {user} whether they were using a VPN or remote desktop service at the time. If not, end "
            f"their sessions, reset the password, and check what was done from {', '.join(suspects)}."
        ),
        mitre=["T1078"],
        events=events,
        key_events=[before, after],
        source_ips=suspects,
        users=[user],
    )
