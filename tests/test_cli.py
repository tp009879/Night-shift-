import json

import pytest

from nightshift.cli import main


def run(*arguments):
    return main([str(a) for a in arguments])


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    folder = tmp_path_factory.mktemp("demo")
    assert run("demo", "--output", folder) == 0
    return folder


def test_demo_makes_everything(demo):
    for name in ("logs/linux/web-01/auth.log", "logs/windows/security_events.csv",
                 "answer_key/answer_key.json", "scan.json", "scorecard.json", "dashboard.html"):
        assert (demo / name).stat().st_size > 0
    card = json.loads((demo / "scorecard.json").read_text())
    totals = card["totals"]
    assert totals["caught"] + totals["missed"] == totals["hidden"] > 0
    assert "attack steps hidden in these logs" in (demo / "dashboard.html").read_text(encoding="utf-8")


def test_running_the_steps_one_by_one_gives_the_same_dashboard(demo, tmp_path):
    for step in ("simulate", "scan", "score", "report"):
        assert run(step, "--output", tmp_path) == 0
    assert (tmp_path / "dashboard.html").read_bytes() == (demo / "dashboard.html").read_bytes()


def test_steps_out_of_order_explain_what_to_do(tmp_path, capsys):
    for step, advice in [("scan", "Run the simulate command first"), ("score", "Run the scan command first"),
                         ("report", "Run the scan command first")]:
        assert run(step, "--output", tmp_path) == 2
        assert advice in capsys.readouterr().err


def test_score_refuses_when_logs_and_answer_key_do_not_match(tmp_path, capsys):
    run("simulate", "--output", tmp_path)
    run("scan", "--output", tmp_path)
    run("simulate", "--output", tmp_path, "--seed", 8)
    assert run("score", "--output", tmp_path) == 2
    assert "Run the scan command again" in capsys.readouterr().err


def test_your_own_logs_and_a_stale_scorecard(demo, tmp_path, capsys):
    log = tmp_path / "auth.log"
    log.write_text("".join(f"Nov  4 08:15:{i:02d} a sshd[1]: Failed password for root\x1b[2J from 203.0.113.9 port 1 ssh2\n"
                           for i in range(20)))
    out = tmp_path / "out"
    run("demo", "--output", out)
    capsys.readouterr()
    assert run("scan", "--output", out, "--logs", log) == 0
    assert run("report", "--output", out) == 0
    printed = capsys.readouterr().out
    assert "older scan" in printed and "\x1b" not in printed
    assert "There is no scorecard" in (out / "dashboard.html").read_text(encoding="utf-8")


def test_scanning_does_not_change_the_logs(demo):
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in (demo / "logs").rglob("*.*")}
    run("scan", "--output", demo)
    assert before == {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in (demo / "logs").rglob("*.*")}


def test_too_few_days_is_a_friendly_error(tmp_path, capsys):
    assert run("simulate", "--output", tmp_path, "--days", 2) == 2
    assert "at least 7 days" in capsys.readouterr().err
