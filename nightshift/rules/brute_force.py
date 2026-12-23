"""Rule 1: brute force.

One IP address fails to log in again and again, hammering the same few accounts.
Compare rule 2, where the attacker tries many accounts a few times each.
"""

from datetime import timedelta

from ..alerts import Alert, duration, name_list, plural, when
from ..event import LOGIN_FAILURE
from ..geo import in_networks
from .common import find_bursts, group_by

ID = "brute_force"
TITLE = "Brute force"


def detect(events, settings, locations):
    window = timedelta(minutes=settings["window_minutes"])

    def looks_bad(recent):
        return (recent.total >= settings["failures"]
                and recent.total / recent.accounts > settings["tries_per_account_above"])

    failures = [e for e in events if e.kind == LOGIN_FAILURE and e.ip]
    for ip, from_this_ip in group_by(failures, lambda e: e.ip).items():
        for burst in find_bursts(from_this_ip, window, looks_bad):
            yield make_alert(ip, burst, settings, locations)


def make_alert(ip, burst, settings, locations):
    users = sorted({e.user for e in burst})
    hosts = sorted({e.host for e in burst})
    place = locations.find(ip) or "an unknown location"
    length = burst[-1].time - burst[0].time
    inside = in_networks(ip, settings["company_networks"])
    if inside:
        meaning = ("The address belongs to the company, so the likeliest cause is a scheduled job or saved "
                   "login with an old password. It could also be an infected computer.")
        next_step = (f"Find out which machine has the address {ip} and what on it uses {name_list(users)}. Update the "
                     f"stored password if that is the cause. If nothing explains it, take the machine off the "
                     f"network and check it for malware.")
    else:
        meaning = ("People mistype a password a few times. They do not do it this often, so this is "
                   "probably a program guessing passwords.")
        next_step = (f"Check whether {ip} ever logged in successfully. If it did not, ask for it to be blocked "
                     f"at the firewall and make sure the targeted accounts use multi-factor login. If it did, "
                     f"treat that account as stolen.")
    huge = len(burst) >= settings["failures"] * 10
    return Alert(
        rule=ID,
        title=f"{plural(len(burst), 'failed login')} from {ip}",
        severity="high" if huge else "medium",
        explanation=(
            f"Starting {when(burst[0].time)}, {ip} ({place}) failed to log in to {name_list(hosts)} "
            f"{plural(len(burst), 'time')} in {duration(length)}. It was going after "
            f"{plural(len(users), 'account')}: {name_list(users)}. {meaning}"
        ),
        next_step=next_step,
        mitre=["T1110.001"],
        events=burst,
        source_ips=[ip],
        users=users,
    )
