"""Rule 5: a new account quickly given admin rights.

Attackers who get in often make their own admin account, so they can come back
even after the stolen password is changed.
"""

from datetime import timedelta

from ..alerts import Alert, duration, short, when
from ..event import ACCOUNT_CREATED, GROUP_ADDED

ID = "new_admin"
TITLE = "New account given admin"


def detect(events, settings, locations):
    window = timedelta(minutes=settings["window_minutes"])
    admin_groups = {name.lower() for name in settings["admin_groups"]}
    created = {}
    for event in events:
        if event.kind == ACCOUNT_CREATED:
            for key in identities(event):
                created[key] = event
        elif event.kind == GROUP_ADDED and event.group.lower() in admin_groups:
            birth = next((created[key] for key in identities(event) if key in created), None)
            if birth and event.time - birth.time <= window:
                yield make_alert(birth, event)
                # One alert per account, even if it joins several admin groups.
                for key in identities(birth):
                    created.pop(key, None)


def identities(event):
    """Ways to recognise an account. The Windows ID comes first because group
    changes name people by directory entry, which can differ from the login name."""
    keys = [("name", event.platform, event.host, event.user)]
    if event.account_id:
        keys.insert(0, ("id", event.account_id))
    return keys


def make_alert(birth, promotion):
    name, gap = short(birth.user), promotion.time - birth.time
    whole_domain = promotion.group.lower() in ("domain admins", "enterprise admins")
    power = ("which controls every computer in the company" if whole_domain
             else f"which gives full control of {birth.host}")
    actor = promotion.actor or birth.actor
    who = f" Both changes were made using {short(actor)}'s account." if actor and actor == birth.actor else ""
    domain_account = birth.platform == "windows" and whole_domain
    return Alert(
        rule=ID,
        title=f"New account {name} became admin after {duration(gap)}",
        severity="critical" if whole_domain else "high",
        explanation=(
            f"The account {name} was created on {birth.host} {when(birth.time)}. Only {duration(gap)} later it was "
            f"added to the group \"{short(promotion.group)}\", {power}.{who} "
            f"Attackers do this to keep a way back in. IT staff also do it when setting up a new administrator."
        ),
        next_step=(
            f"Look for a ticket or request for {name}. If nobody can explain it, disable the account, then "
            f"investigate whoever created it, because that account may be the stolen one."
        ),
        mitre=["T1098.007", "T1136.002" if domain_account else "T1136.001"],
        events=[birth, promotion],
        key_events=[birth, promotion],
        source_ips=[],
        users=[birth.user],
    )
