from nightshift.event import ACCOUNT_CREATED, GROUP_ADDED
from nightshift.rules import new_admin as rule

from .conftest import MONDAY, make_event, minutes, run_rule


def created(name="eve", at=minutes(0), **extra):
    return make_event(ACCOUNT_CREATED, name, at=MONDAY + at, **extra)


def added(name="eve", at=minutes(5), group="sudo", **extra):
    return make_event(GROUP_ADDED, name, at=MONDAY + at, group=group, **extra)


def test_catches_new_linux_account_given_sudo():
    [alert] = run_rule(rule, [created(), added()])
    assert alert.users == ["eve"]
    assert alert.severity == "high"
    assert alert.mitre == ["T1098.007", "T1136.001"]


def test_catches_new_domain_admin_by_windows_id():
    """The group event calls her "eve smith", but the account ID gives it away."""
    windows = {"platform": "windows", "host": "DC-01"}
    [alert] = run_rule(rule, [created("esmith", account_id="S-1-5-21-77", **windows),
                              added("eve smith", group="Domain Admins", account_id="S-1-5-21-77", **windows)])
    assert alert.users == ["esmith"]
    assert alert.severity == "critical"
    assert alert.mitre == ["T1098.007", "T1136.002"]


def test_two_admin_groups_make_one_alert():
    assert len(run_rule(rule, [created(), added(), added(at=minutes(6), group="wheel")])) == 1


def test_ignores_a_normal_new_starter():
    assert run_rule(rule, [created(), added(group="Office Staff")]) == []


def test_ignores_promoting_someone_who_was_already_here():
    assert run_rule(rule, [added("bob")]) == []
    assert run_rule(rule, [created(), added(at=minutes(60 * 24 * 30))]) == []


def test_same_name_on_another_server_is_a_different_account():
    assert run_rule(rule, [created(host="web-01"), added(host="db-01")]) == []


def test_window_is_exact_and_comes_from_config():
    assert len(run_rule(rule, [created(), added(at=minutes(60))])) == 1
    assert run_rule(rule, [created(), added(at=minutes(61))]) == []
    assert len(run_rule(rule, [created(), added(at=minutes(61))], window_minutes=90)) == 1
