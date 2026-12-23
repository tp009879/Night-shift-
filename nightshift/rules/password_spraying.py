"""Rule 2: password spraying.

One IP address tries a common password on lots of accounts, only once or twice
each. Every account sees too few failures to lock, so you have to look at the IP.
"""

from datetime import timedelta

from ..alerts import Alert, duration, name_list, plural, when
from ..event import LOGIN_FAILURE
from .common import find_bursts, group_by

ID = "password_spraying"
TITLE = "Password spraying"


def detect(events, settings, locations):
    window = timedelta(minutes=settings["window_minutes"])

    def looks_bad(recent):
        return (recent.accounts >= settings["accounts"]
                and recent.total / recent.accounts <= settings["tries_per_account_at_most"])

    failures = [e for e in events if e.kind == LOGIN_FAILURE and e.ip]
    for ip, from_this_ip in group_by(failures, lambda e: e.ip).items():
        for burst in find_bursts(from_this_ip, window, looks_bad):
            yield make_alert(ip, burst, settings, locations)


def make_alert(ip, burst, settings, locations):
    users = sorted({e.user for e in burst})
    hosts = sorted({e.host for e in burst})
    place = locations.find(ip) or "an unknown location"
    wide = len(users) >= settings["accounts"] * 2
    return Alert(
        rule=ID,
        title=f"{ip} tried {plural(len(users), 'different account')}",
        severity="high" if wide else "medium",
        explanation=(
            f"Starting {when(burst[0].time)}, {ip} ({place}) failed to log in to "
            f"{plural(len(users), 'different account')} on {name_list(hosts)} within "
            f"{duration(burst[-1].time - burst[0].time)}, averaging {len(burst) / len(users):.1f} tries each. "
            f"The accounts include {name_list(users)}. Trying one common password on many accounts "
            f"avoids lockouts, so no single account looks suspicious by itself."
        ),
        next_step=(
            f"Look for any successful login from {ip} during or after this. Reset the password of any account "
            f"it got into. If the address is a shared one, such as your own VPN, check whether many "
            f"people simply had password trouble at the same time."
        ),
        mitre=["T1110.003"],
        events=burst,
        source_ips=[ip],
        users=users,
    )
