import pytest

from nightshift.event import LOGIN_FAILURE, LOGIN_SUCCESS
from nightshift.geo import Place, distance_km
from nightshift.rules import impossible_travel as rule

from .conftest import LIVERPOOL, LONDON, MONDAY, SINGAPORE, UNKNOWN_PLACE, make_event, minutes, run_rule

VPN_GATEWAY = "192.0.2.193"


def login(ip, at, user="bob", kind=LOGIN_SUCCESS):
    return make_event(kind, user, ip, MONDAY + at)


def test_catches_liverpool_then_singapore_in_an_hour():
    [alert] = run_rule(rule, [login(LIVERPOOL, minutes(0)), login(SINGAPORE, minutes(60))])
    assert alert.source_ips == [SINGAPORE]
    assert "Singapore" in alert.title and "Liverpool" in alert.title
    assert alert.mitre == ["T1078"]


def test_catches_logins_at_the_same_instant():
    assert len(run_rule(rule, [login(LIVERPOOL, minutes(0)), login(SINGAPORE, minutes(0))])) == 1


def test_blames_the_unusual_place_even_if_it_came_first():
    events = [login(SINGAPORE, minutes(0))] + [login(LIVERPOOL, minutes(60 + i)) for i in range(5)]
    [alert] = run_rule(rule, events)
    assert alert.source_ips == [SINGAPORE]


def test_bouncing_back_and_forth_is_one_alert():
    events = [login(ip, minutes(30 * i)) for i, ip in enumerate([LIVERPOOL, SINGAPORE] * 4)]
    [alert] = run_rule(rule, events)
    assert "6 more times" in alert.explanation


def test_ignores_a_real_flight():
    assert run_rule(rule, [login(LIVERPOOL, minutes(0)), login(SINGAPORE, minutes(60 * 20))]) == []


def test_ignores_nearby_cities():
    assert run_rule(rule, [login(LIVERPOOL, minutes(0)), login(LONDON, minutes(5))]) == []


def test_ignores_different_people():
    assert run_rule(rule, [login(LIVERPOOL, minutes(0)), login(SINGAPORE, minutes(5), user="eve")]) == []


def test_ignores_failed_logins():
    assert run_rule(rule, [login(LIVERPOOL, minutes(0)), login(SINGAPORE, minutes(5), kind=LOGIN_FAILURE)]) == []


def test_ignores_the_company_vpn_and_unknown_places():
    assert run_rule(rule, [login(SINGAPORE, minutes(0)), login(VPN_GATEWAY, minutes(5))]) == []
    assert run_rule(rule, [login(LIVERPOOL, minutes(0)), login(UNKNOWN_PLACE, minutes(5))]) == []


def test_speed_limit_comes_from_config():
    events = [login(LIVERPOOL, minutes(0)), login(SINGAPORE, minutes(60 * 10))]     # about 1,100 km/h
    assert len(run_rule(rule, events)) == 1
    assert run_rule(rule, events, max_speed_kmh=2000) == []


def test_distance_against_a_known_figure():
    london, new_york = Place("London", "", 51.5074, -0.1278), Place("New York", "", 40.7128, -74.0060)
    assert distance_km(london, new_york) == pytest.approx(5570, rel=0.005)
