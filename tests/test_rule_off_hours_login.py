"""Tests for the rule you are going to write.

When nightshift/rules/off_hours_login.py is ready, delete the pytestmark line.
The tests use your own settings from config.toml.
"""

import pytest

from nightshift.event import LOGIN_SUCCESS
from nightshift.rules import off_hours_login as rule

from .conftest import LIVERPOOL, MONDAY, OFFICE, make_event, minutes, run_rule

pytestmark = pytest.mark.skip(reason="Rule six is an exercise. Delete this line once you have written it.")

DAY = 60 * 24


def office_week(user="bob", ip=OFFICE):
    """Monday to Friday, logging in at 09:00 and 14:00."""
    return [make_event(LOGIN_SUCCESS, user, ip, MONDAY + minutes(DAY * day + extra))
            for day in range(5) for extra in (0, 300)]


def test_catches_a_day_worker_logging_in_at_3am():
    at_3am = make_event(LOGIN_SUCCESS, "bob", LIVERPOOL, MONDAY + minutes(DAY * 2 - 360))
    [alert] = run_rule(rule, office_week() + [at_3am])
    assert alert.users == ["bob"]
    assert at_3am in alert.events


def test_ignores_office_hours():
    assert run_rule(rule, office_week()) == []


def test_stretch_goal_ignores_someone_who_always_works_nights():
    """Harder. It is fine to leave this one failing at first, then come back."""
    nights = [make_event(LOGIN_SUCCESS, "gtallow", "192.0.2.210", MONDAY + minutes(DAY * day + 60 * 18))
              for day in range(10)]
    assert run_rule(rule, nights) == []
