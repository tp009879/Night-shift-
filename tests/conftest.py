"""Shared test helpers."""

from datetime import datetime, timedelta, timezone

import pytest

from nightshift.alerts import SEVERITIES
from nightshift.config import DEFAULT_LOCATIONS, load_config, rule_settings
from nightshift.event import Event
from nightshift.geo import Locations
from nightshift.mitre import TECHNIQUES
from nightshift.simulator import simulate

MONDAY = datetime(2026, 11, 2, 9, 0, tzinfo=timezone.utc)


def minutes(number):
    return timedelta(minutes=number)


def seconds(number):
    return timedelta(seconds=number)


@pytest.fixture(scope="session")
def simulated(tmp_path_factory):
    """One simulated fortnight, shared by the tests that only read it."""
    folder = tmp_path_factory.mktemp("simulated")
    summary = simulate(folder, seed=3)
    return folder, summary


# ---------------------------------------------------------------- rule tests

OFFICE = "192.0.2.10"
LIVERPOOL = "198.51.100.5"
LONDON = "198.51.100.70"
SINGAPORE = "203.0.113.50"
UNKNOWN_PLACE = "203.0.113.250"


def make_event(kind, user="bob", ip=None, at=MONDAY, host="web-01", platform="linux", **extra):
    make_event.count += 1
    return Event(time=at, kind=kind, platform=platform, host=host, user=user, ip=ip,
                 file="test.log", line_number=make_event.count, raw=f"{kind} {user} {ip}", **extra)


make_event.count = 0


def run_rule(rule, events, **overrides):
    """Run one rule with the real config.toml, optionally changing a setting."""
    settings = rule_settings(load_config(), rule.ID)
    settings.update(overrides)
    alerts = list(rule.detect(sorted(events, key=lambda e: e.time), settings, Locations.load(DEFAULT_LOCATIONS)))
    for alert in alerts:
        check_alert(alert)
    return alerts


def check_alert(alert):
    """Every alert, from every rule, must be complete."""
    assert alert.severity in SEVERITIES
    assert alert.title and len(alert.explanation) > 80 and len(alert.next_step) > 40
    assert alert.events and alert.users
    assert alert.mitre and all(technique in TECHNIQUES for technique in alert.mitre)
