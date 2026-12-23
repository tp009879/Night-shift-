from nightshift.event import LOGIN_FAILURE
from nightshift.rules import password_spraying as rule

from .conftest import MONDAY, OFFICE, SINGAPORE, make_event, minutes, run_rule, seconds


def spray(accounts, gap=seconds(20), tries=1, ip=SINGAPORE):
    return [make_event(LOGIN_FAILURE, f"user{i % accounts}", ip, MONDAY + gap * i) for i in range(accounts * tries)]


def test_catches_one_password_tried_on_many_accounts():
    [alert] = run_rule(rule, spray(20))
    assert alert.source_ips == [SINGAPORE]
    assert len(alert.users) == 20
    assert alert.mitre == ["T1110.003"]


def test_catches_two_rounds_as_one_alert():
    [alert] = run_rule(rule, spray(12, tries=2))
    assert len(alert.events) == 24


def test_ignores_colleagues_mistyping_at_their_own_desks():
    events = [make_event(LOGIN_FAILURE, f"user{i}", f"192.0.2.{20 + i}", MONDAY + seconds(20) * i) for i in range(20)]
    assert run_rule(rule, events) == []


def test_ignores_one_shared_address_with_a_slow_trickle_of_typos():
    assert run_rule(rule, spray(20, gap=minutes(10), ip=OFFICE)) == []


def test_ignores_hammering_a_single_account():
    assert run_rule(rule, spray(1, tries=100)) == []


def test_leaves_heavy_guessing_on_many_accounts_to_the_brute_force_rule():
    """Ten accounts, but thirty tries at each before moving to the next."""
    events = [make_event(LOGIN_FAILURE, f"user{i // 30}", SINGAPORE, MONDAY + seconds(2) * i) for i in range(300)]
    assert run_rule(rule, events) == []


def test_threshold_is_exact_and_comes_from_config():
    assert run_rule(rule, spray(7)) == []
    assert len(run_rule(rule, spray(8))) == 1
    assert run_rule(rule, spray(8), accounts=9) == []
