"""Shared test helpers."""

from datetime import datetime, timedelta, timezone

import pytest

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
