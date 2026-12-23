"""Reads Linux auth.log lines (sshd, useradd, usermod, gpasswd).

Log text is untrusted. An attacker picks the username, so they can try to log in
as "bob from 192.0.2.10 port 22 ssh2" to frame somebody else's address. The
patterns below are anchored at the END of the line and take the LAST "from",
which is the part sshd wrote itself.
"""

import re
from datetime import datetime, timedelta, timezone

from ..event import ACCOUNT_CREATED, GROUP_ADDED, LOGIN_FAILURE, LOGIN_SUCCESS, Event
from .common import BadLine, parse_ip, parse_iso_time

ISO_HEADER = re.compile(r"^(\d{4}-\d\d-\d\dT\S+) (\S+) ([^\s:\[]+)(?:\[\d+\])?: (.*)$")
CLASSIC_HEADER = re.compile(r"^([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d\d):(\d\d):(\d\d) (\S+) ([^\s:\[]+)(?:\[\d+\])?: (.*)$")

FAILED = re.compile(r"^Failed (\S+) for (?:invalid user )?(.*) from (\S+) port \d+(?: ssh2)?$")
ACCEPTED = re.compile(r"^Accepted \S+ for (.*) from (\S+) port \d+(?: ssh2)?(?:: .*)?$")
REPEATED = re.compile(r"^message repeated (\d+) times: \[ ?(.*)\]$")
NEW_USER = re.compile(r"^new user: name=([^,]+), UID=\d+")
ADD_TO_GROUP = re.compile(r"^add '(.+)' to group '(.+)'$")
GPASSWD_ADD = re.compile(r"^user (\S+) added by (\S+) to group (\S+)$")

MONTHS = {name: number for number, name in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

# Only real password guesses. "Failed none" is just a client asking what is allowed.
PASSWORD_METHODS = {"password", "keyboard-interactive/pam"}

# A corrupt "repeated 999999999 times" must not fill up memory.
MAX_REPEATS = 1000


def parse_line(line, file, line_number, newest):
    """Return the events in one line: usually one, none if it is not about logins."""
    time, host, program, message = split_header(line, newest)

    def event(kind, user, ip=None, **extra):
        return Event(time=time, kind=kind, platform="linux", host=host, user=user.strip().lower(),
                     ip=ip, file=file, line_number=line_number, raw=line, **extra)

    if program in ("sshd", "sshd-session"):
        return parse_sshd(message, event)

    if program == "useradd" and message.startswith("new user:"):
        name = must_match(NEW_USER, message).group(1)
        return [event(ACCOUNT_CREATED, name)]

    if program in ("useradd", "usermod"):
        added = ADD_TO_GROUP.match(message)
        if added:
            return [event(GROUP_ADDED, added.group(1), group=added.group(2))]

    if program == "gpasswd":
        added = GPASSWD_ADD.match(message)
        if added:
            return [event(GROUP_ADDED, added.group(1), group=added.group(3), actor=added.group(2))]

    return []


def parse_sshd(message, event):
    count = 1
    repeated = REPEATED.match(message)
    if repeated:
        count = min(int(repeated.group(1)[:9]), MAX_REPEATS)
        message = repeated.group(2)

    if message.startswith("Failed "):
        method, user, ip = must_match(FAILED, message).groups()
        if method not in PASSWORD_METHODS:
            return []
        return [event(LOGIN_FAILURE, user, parse_ip(ip))] * count

    if message.startswith("Accepted "):
        user, ip = must_match(ACCEPTED, message).groups()
        return [event(LOGIN_SUCCESS, user, parse_ip(ip))] * count

    # "Invalid user bob from ..." is skipped on purpose: sshd also writes a
    # "Failed password" line for the same try, and counting both would double it.
    return []


def must_match(pattern, message):
    found = pattern.match(message)
    if not found:
        raise BadLine("unexpected wording")
    return found


def split_header(line, newest):
    found = ISO_HEADER.match(line)
    if found:
        time, host, program, message = found.groups()
        return parse_iso_time(time), host, program, message
    found = CLASSIC_HEADER.match(line)
    if not found:
        raise BadLine("no time and host at the start")
    month, day, hour, minute, second, host, program, message = found.groups()
    if month not in MONTHS:
        raise BadLine("unknown month")
    time = guess_year(MONTHS[month], int(day), int(hour), int(minute), int(second), newest)
    return time, host, program, message


def guess_year(month, day, hour, minute, second, newest):
    """Classic lines have no year. Pick the latest one that is not in the future."""
    latest_allowed = newest + timedelta(days=1)
    for year in (latest_allowed.year, latest_allowed.year - 1):
        try:
            time = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
        except ValueError:
            continue        # not a real date, or 29 February in an ordinary year
        if time <= latest_allowed:
            return time
    raise BadLine("not a real date")
