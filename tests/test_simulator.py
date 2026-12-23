import ast
import ipaddress
import json
import re
from pathlib import Path

import nightshift.simulator
from nightshift.simulator import simulate

DOCUMENTATION_RANGES = [ipaddress.ip_network(n) for n in
                        ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def read_all(folder):
    return {str(p.relative_to(folder)): p.read_bytes() for p in sorted(folder.rglob("*")) if p.is_file()}


def test_same_seed_gives_identical_files(tmp_path):
    simulate(tmp_path / "a", seed=11)
    simulate(tmp_path / "b", seed=11)
    simulate(tmp_path / "c", seed=12)
    assert read_all(tmp_path / "a") == read_all(tmp_path / "b")
    assert read_all(tmp_path / "a") != read_all(tmp_path / "c")


def test_answer_key_is_not_among_the_logs(simulated):
    folder, _ = simulated
    assert (folder / "answer_key" / "answer_key.json").exists()
    logs = list((folder / "logs").rglob("*.*"))
    assert {p.suffix for p in logs} == {".log", ".csv"}
    for path in logs:
        assert "ATTACK-" not in path.read_text(encoding="utf-8")


def test_only_documentation_addresses_are_used(simulated):
    folder, _ = simulated
    found = set()
    for path in (folder / "logs").rglob("*.*"):
        found |= set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", path.read_text(encoding="utf-8")))
        found |= set(re.findall(r"2001:db8:[0-9a-f:]+", path.read_text(encoding="utf-8")))
    assert len(found) > 50
    for address in found:
        assert any(ipaddress.ip_address(address) in network for network in DOCUMENTATION_RANGES), address


def test_every_kind_of_attack_and_decoy_is_present(simulated):
    folder, _ = simulated
    key = json.loads((folder / "answer_key" / "answer_key.json").read_text())
    rules = {e["rule"] for attack in key["attacks"] for e in attack["expected"]}
    assert rules == {"brute_force", "password_spraying", "success_after_failures",
                     "impossible_travel", "new_admin", "off_hours_login"}
    assert len(key["decoys"]) >= 8


def test_works_for_many_seeds_and_lengths(tmp_path):
    for seed in range(25):
        simulate(tmp_path, seed=seed, days=7 + seed % 10)


def test_simulator_does_not_know_about_the_detector():
    """If it peeked at the thresholds, the scores would be meaningless."""
    for path in Path(nightshift.simulator.__file__).parent.glob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert node.level < 2 and "nightshift" not in (node.module or ""), path
            if isinstance(node, ast.Import):
                assert all("nightshift" not in n.name and n.name != "tomllib" for n in node.names), path
