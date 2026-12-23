"""The one event shape that both log formats are turned into."""

from dataclasses import dataclass
from datetime import datetime

LOGIN_SUCCESS = "login_success"
LOGIN_FAILURE = "login_failure"
ACCOUNT_CREATED = "account_created"
GROUP_ADDED = "group_added"


@dataclass(frozen=True, slots=True)
class Event:
    time: datetime          # always UTC
    kind: str               # one of the four constants above
    platform: str           # "linux" or "windows"
    host: str               # the machine that wrote the line
    user: str               # who logged in, or which account was created or changed
    ip: str | None          # where from; None if the log does not say
    file: str               # which log file
    line_number: int
    raw: str                # the original line, kept as evidence
    account_id: str = ""    # Windows SID; steadier than a name
    group: str = ""         # only for GROUP_ADDED
    actor: str = ""         # who made the change, if the log says
