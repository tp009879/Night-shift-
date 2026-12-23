import json
import re

import pytest

from nightshift import mitre
from nightshift.alerts import SEVERITIES, duration, name_list
from nightshift.config import DEFAULT_CONFIG, DEFAULT_LOCATIONS, ConfigError, load_config, rule_settings
from nightshift.engine import scan
from nightshift.geo import Locations

from .conftest import minutes, seconds


@pytest.fixture(scope="module")
def result(simulated):
    return scan(simulated[0] / "logs", load_config(), Locations.load(DEFAULT_LOCATIONS))


def test_scan_result_survives_json(result):
    assert json.loads(json.dumps(result)) == result


def test_every_alert_is_complete(result):
    assert len(result["alerts"]) > 10
    for alert in result["alerts"]:
        assert alert["severity"] in SEVERITIES
        assert alert["explanation"] and alert["next_step"] and alert["mitre"]
        assert 1 <= len(alert["evidence"]) <= 8 and alert["evidence_total"] >= len(alert["evidence"])
    assert [a["id"] for a in result["alerts"]][:2] == ["NS-001", "NS-002"]


def test_evidence_points_at_real_lines(result, simulated):
    for alert in result["alerts"]:
        for item in alert["evidence"]:
            lines = (simulated[0] / "logs" / item["file"]).read_text(encoding="utf-8").split("\n")
            assert lines[item["line"] - 1] == item["text"]


def test_successful_break_in_is_always_in_the_evidence(result):
    for alert in result["alerts"]:
        if alert["rule"] == "success_after_failures":
            assert any("Accepted" in e["text"] or ",4624," in e["text"] for e in alert["evidence"])


def test_unwritten_and_disabled_rules_do_not_break_a_scan(simulated):
    config = load_config()
    config["rules"]["off_hours_login"]["enabled"] = True
    config["rules"]["brute_force"]["enabled"] = False
    config["rules"].pop("new_admin")
    result = scan(simulated[0] / "logs", config, Locations.load(DEFAULT_LOCATIONS))
    status = {r["id"]: r["status"] for r in result["rules"]}
    assert (status["brute_force"], status["new_admin"], status["password_spraying"]) == ("off", "off", "on")
    assert status["off_hours_login"] in ("not written yet", "on")
    assert not any(a["rule"] == "brute_force" for a in result["alerts"])


def test_empty_folder_gives_an_empty_result(tmp_path):
    result = scan(tmp_path, load_config(), Locations.load(DEFAULT_LOCATIONS))
    assert result["alerts"] == [] and result["period"] is None


def test_missing_setting_gives_a_clear_message():
    settings = rule_settings(load_config(), "brute_force")
    del settings["failures"]
    with pytest.raises(ConfigError, match=r"no 'failures' under \[rules.brute_force\]"):
        settings["failures"]


def test_broken_config_gives_a_clear_message(tmp_path):
    (tmp_path / "bad.toml").write_text("this is not = = toml")
    with pytest.raises(ConfigError, match="not valid TOML"):
        load_config(tmp_path / "bad.toml")
    with pytest.raises(ConfigError, match="no config file"):
        load_config(tmp_path / "missing.toml")
    assert DEFAULT_CONFIG.exists()


def test_mitre_ids_are_well_formed_and_link_to_the_right_page():
    assert mitre.describe("T1110.003")["url"] == "https://attack.mitre.org/techniques/T1110/003/"
    assert mitre.describe("T1078")["name"] == "Valid Accounts"
    assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", technique) for technique in mitre.TECHNIQUES)


def test_wording_helpers():
    assert duration(seconds(1)) == "1 second"
    assert duration(minutes(22)) == "22 minutes"
    assert duration(minutes(60 * 24 * 3)) == "3 days"
    assert name_list(["a", "b"]) == "a and b"
    assert name_list("abcde") == "a, b, c and 2 others"
    assert len(name_list(["x" * 5000])) < 60
    assert name_list([""]) == "(blank name)"
