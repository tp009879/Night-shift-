from nightshift.scoring import as_text, score


def alert(number, rule="brute_force", ips=("203.0.113.9",), users=("bob",), start="10:00", end="10:10"):
    return {"id": f"NS-{number}", "rule": rule, "source_ips": list(ips), "users": list(users),
            "start": f"2026-11-04T{start}:00+00:00", "end": f"2026-11-04T{end}:00+00:00"}


def goal(rule="brute_force", ips=("203.0.113.9",), users=("bob",), start="10:00", end="10:10"):
    return {"rule": rule, "ips": list(ips), "users": list(users),
            "start": f"2026-11-04T{start}:00+00:00", "end": f"2026-11-04T{end}:00+00:00"}


def attack(*goals, style="loud"):
    return {"id": "ATTACK-01", "kind": "test", "style": style, "story": "A test attack.", "expected": list(goals)}


def mark(alerts, attacks=(), decoys=(), statuses=None):
    statuses = statuses or {"brute_force": "on", "impossible_travel": "on"}
    rules = [{"id": key, "title": key, "status": value} for key, value in statuses.items()]
    return score({"alerts": alerts, "rules": rules},
                 {"seed": 1, "days": 7, "attacks": list(attacks), "decoys": list(decoys)})


def totals(card):
    return tuple(card["totals"][key] for key in ("hidden", "caught", "missed", "false_alarms", "side_alerts"))


def test_caught():
    card = mark([alert(1)], [attack(goal())])
    assert totals(card) == (1, 1, 0, 0, 0)
    assert (card["catch_rate"], card["real_alert_rate"]) == (1.0, 1.0)


def test_missed():
    card = mark([], [attack(goal(), style="stealthy")])
    assert totals(card) == (1, 0, 1, 0, 0)
    assert card["missed"][0]["attack"] == "ATTACK-01"
    assert card["by_style"]["stealthy"] == {"hidden": 1, "caught": 0}
    assert card["real_alert_rate"] is None


def test_false_alarm_is_explained_by_a_decoy():
    decoy = {"kind": "x", "story": "Forgot a password.", **goal()}
    card = mark([alert(1)], decoys=[decoy])
    assert totals(card) == (0, 0, 0, 1, 0)
    assert card["verdicts"]["NS-1"]["why"] == "Forgot a password."


def test_wrong_time_or_wrong_address_does_not_count():
    assert totals(mark([alert(1, start="15:00", end="15:10")], [attack(goal())])) == (1, 0, 1, 1, 0)
    assert totals(mark([alert(1, ips=["192.0.2.10"])], [attack(goal())])) == (1, 0, 1, 1, 0)


def test_right_attack_wrong_rule_is_a_side_alert_not_a_catch():
    card = mark([alert(1, rule="impossible_travel")], [attack(goal())])
    assert totals(card) == (1, 0, 1, 0, 1)


def test_two_alerts_for_one_attack_count_as_one_catch():
    assert totals(mark([alert(1), alert(2, start="10:05")], [attack(goal())])) == (1, 1, 0, 0, 0)


def test_rules_that_are_off_do_not_affect_the_totals():
    statuses = {"brute_force": "on", "off_hours_login": "off"}
    card = mark([alert(1)], [attack(goal()), attack(goal(rule="off_hours_login"))], statuses=statuses)
    assert totals(card) == (1, 1, 0, 0, 0)
    assert "off, not counted" in as_text(card)
