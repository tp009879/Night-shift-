"""Reads a CSV export of Windows Security events.

Event IDs used:
    4624  a login worked              4720  an account was created
    4625  a login failed              4728  someone was added to a domain-wide (global) group
                                      4732  ... to a group on one machine (domain local)
                                      4756  ... to a group shared across domains (universal)
"""

import csv
import re

from ..event import ACCOUNT_CREATED, GROUP_ADDED, LOGIN_FAILURE, LOGIN_SUCCESS, Event
from .common import BadLine, parse_ip, parse_iso_time

REQUIRED = {"TimeCreated", "EventID", "Computer", "TargetUserName"}

# How the person logged in. We skip batch jobs (4) and services (5) because
# Windows starts those itself.
HUMAN_LOGON_TYPES = {"2", "3", "7", "8", "9", "10", "11"}
MEMBER_NAME = re.compile(r"^CN=((?:[^,\\]|\\.)+)", re.IGNORECASE)


def split_row(line):
    """Read exactly one line as one row, so a stray quote cannot swallow the file."""
    try:
        return next(csv.reader([line], strict=True), [])
    except csv.Error as error:
        raise BadLine(f"broken CSV: {error}") from error


def parse_header(line):
    columns = [name.strip() for name in split_row(line)]
    if not REQUIRED <= set(columns):
        raise BadLine("missing column names")
    return columns


def parse_line(line, file, line_number, columns):
    """Return the events in one row: one, or none if it is not about logins."""
    values = split_row(line)
    if len(values) != len(columns):
        raise BadLine("wrong number of columns")
    row = dict(zip(columns, values))
    time = parse_iso_time(row["TimeCreated"])
    event_id = row["EventID"].strip()
    if not event_id.isascii() or not event_id.isdigit():
        raise BadLine("bad event ID")

    def event(kind, user, **extra):
        return Event(time=time, kind=kind, platform="windows", host=row["Computer"].split(".")[0],
                     user=tidy_name(user), file=file, line_number=line_number, raw=line, **extra)

    if event_id in ("4624", "4625"):
        user = row["TargetUserName"]
        # Names ending in $ are computers, not people.
        if user.endswith("$") or row.get("LogonType", "3").strip() not in HUMAN_LOGON_TYPES:
            return []
        kind = LOGIN_SUCCESS if event_id == "4624" else LOGIN_FAILURE
        return [event(kind, user, ip=parse_ip(row.get("IpAddress", "")))]

    if event_id == "4720":
        return [event(ACCOUNT_CREATED, row["TargetUserName"], ip=None,
                      account_id=blank(row.get("TargetSid")), actor=tidy_name(row.get("SubjectUserName", "")))]

    if event_id in ("4728", "4732", "4756"):
        # The "target" here is the group. The person is the "member".
        member = MEMBER_NAME.match(row.get("MemberName", ""))
        return [event(GROUP_ADDED, member.group(1) if member else "", ip=None,
                      account_id=blank(row.get("MemberSid")), group=row["TargetUserName"],
                      actor=tidy_name(row.get("SubjectUserName", "")))]
    return []


def tidy_name(name):
    """BRACKWATER\\Bob and bob@brackwater.example are both just "bob"."""
    name = blank(name).lower()
    if "\\" in name:
        name = name.rsplit("\\", 1)[1]
    return name.split("@")[0] if "@" in name[1:] else name


def blank(value):
    value = (value or "").strip()
    return "" if value == "-" else value
