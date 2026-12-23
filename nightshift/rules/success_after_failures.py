"""Rule 3: a successful login after many failures.

This is the moment a guessing attack works, so it matters more than the guessing.
"""

from collections import defaultdict
from datetime import timedelta

from ..alerts import Alert, name_list, plural, when
from ..event import LOGIN_FAILURE, LOGIN_SUCCESS
from ..geo import in_networks
from .common import SlidingWindow

ID = "success_after_failures"
TITLE = "Success after many failures"


def detect(events, settings, locations):
    length = timedelta(minutes=settings["window_minutes"])
    windows = defaultdict(lambda: SlidingWindow(length))    # recent failures, per IP
    cases = []                                              # what becomes an alert
    open_case = {}                                          # the latest case, per IP

    for event in events:
        if not event.ip:
            continue
        recent = windows[event.ip]
        if event.kind == LOGIN_FAILURE:
            recent.add(event)
        elif event.kind == LOGIN_SUCCESS:
            recent.forget_before(event.time - length)
            same_account = recent.tries_per_account[event.user]
            if same_account < settings["failures_same_account"] and recent.total < settings["failures_same_ip"]:
                continue
            case = open_case.get(event.ip)
            if case and event.time - case["successes"][-1].time <= length:
                # Same address, still going: add to the alert we already have.
                if event.user not in {s.user for s in case["successes"]}:
                    case["successes"].append(event)
                    known = {id(f) for f in case["failures"]}
                    case["failures"] += [f for f in recent.events if id(f) not in known]
            else:
                case = {"failures": list(recent.events), "successes": [event]}
                open_case[event.ip] = case
                cases.append(case)

    for case in cases:
        yield make_alert(case["failures"], case["successes"], settings, locations)


def make_alert(failures, successes, settings, locations):
    first = successes[0]
    ip = first.ip
    users = sorted({s.user for s in successes})
    place = locations.find(ip) or "an unknown location"
    tried = {f.user for f in failures}
    inside = in_networks(ip, settings["company_networks"])
    if tried <= set(users):
        lead_up = f"{plural(len(failures), 'failed try', 'failed tries')} on the same account"
    else:
        lead_up = f"{plural(len(failures), 'failed login')} across {plural(len(tried), 'account')}"
    meaning = ("The address belongs to the company, so this may just be a colleague who forgot a password, "
               "but it still needs checking." if inside else
               "The address is outside the company, so the password was probably guessed and someone else "
               "may be inside the account now.")
    return Alert(
        rule=ID,
        title=f"{ip} got into {name_list(users)} after {plural(len(failures), 'failure')}",
        severity="medium" if inside else "critical",
        explanation=(
            f"{when(first.time)}, {ip} ({place}) logged in to {first.host} as {name_list(users)}, "
            f"right after {lead_up}. {meaning}"
        ),
        next_step=(
            f"Contact the owner of {name_list(users)} by phone, not email, and ask if it was them. If not, or if "
            f"you cannot reach them, disable the account, end its open sessions, and review everything it did "
            f"after {first.time:%H:%M} UTC."
        ),
        mitre=["T1078", "T1110"],
        events=failures + successes,
        key_events=successes,
        source_ips=[ip],
        users=users,
    )
