from nightshift.event import LOGIN_FAILURE, LOGIN_SUCCESS
from nightshift.rules import success_after_failures as rule

from .conftest import MONDAY, OFFICE, SINGAPORE, make_event, minutes, run_rule, seconds


def failures(count, user="bob", ip=SINGAPORE, gap=seconds(10)):
    return [make_event(LOGIN_FAILURE, user, ip, MONDAY + gap * i) for i in range(count)]


def success(at, user="bob", ip=SINGAPORE):
    return make_event(LOGIN_SUCCESS, user, ip, MONDAY + at)


def test_catches_a_guessed_password():
    login = success(minutes(5))
    [alert] = run_rule(rule, failures(20) + [login])
    assert alert.severity == "critical"
    assert alert.users == ["bob"]
    assert login in alert.key_events
    assert "20 failed tries" in alert.explanation


def test_catches_a_spray_that_got_lucky():
    """The account that opened had no failures. The address had plenty."""
    others = [make_event(LOGIN_FAILURE, f"user{i}", SINGAPORE, MONDAY + seconds(10) * i) for i in range(12)]
    [alert] = run_rule(rule, others + [success(minutes(3))])
    assert alert.users == ["bob"]
    assert "12 accounts" in alert.explanation


def test_logging_in_again_does_not_make_a_second_alert():
    assert len(run_rule(rule, failures(10) + [success(minutes(3)), success(minutes(6)), success(minutes(9))])) == 1


def test_ignores_two_typos_then_success():
    assert run_rule(rule, failures(2, ip=OFFICE) + [success(minutes(1), ip=OFFICE)]) == []


def test_ignores_the_real_owner_logging_in_from_elsewhere():
    """Somebody attacks bob from Singapore while bob works normally at his desk."""
    assert run_rule(rule, failures(50) + [success(minutes(2), ip=OFFICE)]) == []


def test_ignores_failures_that_were_hours_ago():
    assert run_rule(rule, failures(20) + [success(minutes(300))]) == []


def test_company_address_is_less_severe():
    [alert] = run_rule(rule, failures(6, ip=OFFICE) + [success(minutes(3), ip=OFFICE)])
    assert alert.severity == "medium"


def test_threshold_is_exact_and_comes_from_config():
    assert run_rule(rule, failures(4) + [success(minutes(3))]) == []
    assert len(run_rule(rule, failures(5) + [success(minutes(3))])) == 1
    assert run_rule(rule, failures(5) + [success(minutes(3))], failures_same_account=6) == []
