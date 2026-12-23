"""Finds log files, reads them line by line, and counts what could not be read.

This only ever opens files for reading.
"""

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import linux, windows
from .common import BadLine, parse_iso_time

MAX_LINE_BYTES = 64 * 1024
STARTS_WITH_DATE = re.compile(r"^\d{4}-\d\d-\d\dT[^\s,]+")


@dataclass
class FileReport:
    """What happened to every line in one file. The three counts add up to `lines`."""

    file: str
    lines: int = 0
    used: int = 0           # turned into login events
    ignored: int = 0        # fine, but not about logins
    bad: int = 0            # broken
    bad_line_numbers: list = field(default_factory=list)    # the first few

    def count_bad(self, line_number):
        self.bad += 1
        if len(self.bad_line_numbers) < 10:
            self.bad_line_numbers.append(line_number)


def find_logs(path):
    """Every .log and .csv file in a folder, or just the one file given."""
    path = Path(path)
    if path.is_file():
        return [path]
    if not path.is_dir():
        raise FileNotFoundError(f"no logs at {path}")
    return sorted(p for p in path.rglob("*") if p.suffix.lower() in (".log", ".csv") and p.is_file())


def fingerprint(path):
    """A short code that changes if any log file changes. Lets the score command
    notice when a scan and an answer key do not belong together."""
    digest = hashlib.sha256()
    for file in find_logs(path):
        digest.update(file.name.encode("utf-8", "replace") + b"\0")
        with open(file, "rb") as handle:
            digest.update(hashlib.file_digest(handle, "sha256").digest())
    return digest.hexdigest()[:16]


def read_logs(path, syslog_year="auto"):
    """Read everything. Returns (events in time order, one FileReport per file)."""
    root = Path(path)
    files = find_logs(root)
    if syslog_year == "auto":
        newest = newest_date(files)
    else:
        newest = datetime(int(syslog_year), 12, 30, tzinfo=timezone.utc)

    events, reports = [], []
    for file in files:
        name = file.relative_to(root).as_posix() if root.is_dir() else file.name
        report = FileReport(name)
        parse = parse_windows_file if file.suffix.lower() == ".csv" else parse_linux_file
        events.extend(parse(file, report, newest))
        reports.append(report)
    events.sort(key=lambda e: (e.time, e.file, e.line_number))
    return events, reports


def parse_linux_file(file, report, newest):
    for number, line in numbered_lines(file, report):
        try:
            found = linux.parse_line(line, report.file, number, newest)
        except BadLine:
            report.count_bad(number)
            continue
        yield from counted(found, report)


def parse_windows_file(file, report, newest):
    columns = None
    for number, line in numbered_lines(file, report):
        try:
            if columns is None:
                columns = windows.parse_header(line)
                found = []
            else:
                found = windows.parse_line(line, report.file, number, columns)
        except BadLine:
            report.count_bad(number)
            continue
        yield from counted(found, report)


def counted(found, report):
    if found:
        report.used += 1
    else:
        report.ignored += 1
    return found


def numbered_lines(file, report):
    """Yield (line number, text). Counts every line, and gives up on huge ones."""
    for number, line in enumerate(raw_lines(file), start=1):
        report.lines += 1
        if line is None:
            report.count_bad(number)
        elif line.strip():
            yield number, line
        else:
            report.ignored += 1


def raw_lines(file):
    """Yield each line as text, or None for a line that is far too long.

    Bytes that are not valid UTF-8 become a "?" symbol instead of an error.
    """
    first = True
    with open(file, "rb") as handle:
        while chunk := handle.readline(MAX_LINE_BYTES):
            if len(chunk) == MAX_LINE_BYTES and not chunk.endswith(b"\n"):
                while chunk and not chunk.endswith(b"\n"):
                    chunk = handle.readline(MAX_LINE_BYTES)
                yield None
            else:
                encoding = "utf-8-sig" if first else "utf-8"    # Windows likes to add a hidden mark
                yield chunk.decode(encoding, errors="replace").rstrip("\r\n")
            first = False


def newest_date(files):
    """The newest full date in the logs, used to work out missing years.

    A single date with nothing else within a week of it is treated as corruption,
    otherwise one line claiming to be from 2099 would shift every other line.
    """
    dates = []
    for file in files:
        for line in raw_lines(file):
            found = STARTS_WITH_DATE.match(line or "")
            if found:
                try:
                    dates.append(parse_iso_time(found.group()))
                except BadLine:
                    pass
    dates.sort()
    for older, newer in zip(reversed(dates[:-1]), reversed(dates)):
        if newer - older <= timedelta(days=7):
            return newer
    return dates[-1] if len(dates) == 1 else datetime.now(timezone.utc)
