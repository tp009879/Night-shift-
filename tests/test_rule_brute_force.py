from nightshift.event import LOGIN_FAILURE, LOGIN_SUCCESS
from nightshift.rules import brute_force as rule

from .conftest import MONDAY, OFFICE, SINGAPORE, make_event, minutes, run_rule, seconds


def guesses(count, gap, users=("root",), ip=SINGAPORE):
    return [make_event(LOGIN_FAILURE, users[i % len(users)], ip, MONDAY + gap * i) for i in range(count)]


def test_catches_fast_guessing_as_one_alert():
    [alert] = run_rule(rule, guesses(60, seconds(5)))
    assert alert.source_ips == [SINGAPORE]
    assert alert.users == ["root"]
    assert len(alert.events) == 60
    assert alert.mitre == ["T1110.001"]
    assert "Singapore" in alert.explanation


def test_catches_guessing_across_a_few_accounts():
    assert len(run_rule(rule, guesses(30, seconds(5), users=("root", "admin", "test")))) == 1


def test_very_large_attack_is_more_severe():
    [small], [large] = run_rule(rule, guesses(15, seconds(5))), run_rule(rule, guesses(150, seconds(5)))
    assert (small.severity, large.severity) == ("medium", "high")


def test_two_attacks_a_day_apart_are_two_alerts():
    later = [make_event(LOGIN_FAILURE, "root", SINGAPORE, MONDAY + minutes(1440) + seconds(5) * i) for i in range(20)]
    assert len(run_rule(rule, guesses(20, seconds(5)) + later)) == 2


def test_ignores_a_few_typos():
    typos = guesses(4, seconds(10), users=("bob",), ip=OFFICE)
    assert run_rule(rule, typos + [make_event(LOGIN_SUCCESS, "bob", OFFICE, MONDAY + minutes(1))]) == []


def test_ignores_typos_spread_over_the_day():
    assert run_rule(rule, guesses(20, minutes(25), users=("bob",), ip=OFFICE)) == []


def test_threshold_is_exact_and_comes_from_config():
    assert run_rule(rule, guesses(9, seconds(5))) == []
    assert len(run_rule(rule, guesses(10, seconds(5)))) == 1
    assert run_rule(rule, guesses(10, seconds(5)), failures=11) == []


def test_leaves_spraying_to_the_spraying_rule():
    assert run_rule(rule, guesses(30, seconds(5), users=[f"user{i}" for i in range(30)])) == []


def test_company_address_gets_different_advice():
    [alert] = run_rule(rule, guesses(20, seconds(5), users=("svc-reports",), ip=OFFICE))
    assert "scheduled job" in alert.explanation
    assert "firewall" not in alert.next_step
