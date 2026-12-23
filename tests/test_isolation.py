"""The detector must never see the answer key. These tests try to prove it."""

import ast
import json
import shutil
import sys
from pathlib import Path

import nightshift
from nightshift.config import DEFAULT_LOCATIONS, load_config
from nightshift.engine import scan
from nightshift.geo import Locations

PACKAGE = Path(nightshift.__file__).parent
# Everything that runs during a scan.
DETECTOR = [PACKAGE / name for name in ("engine.py", "alerts.py", "event.py", "config.py", "geo.py", "mitre.py")]
DETECTOR += sorted((PACKAGE / "rules").glob("*.py")) + sorted((PACKAGE / "parsers").glob("*.py"))

opened_files = []
recording = False


def note_opened_files(event, args):
    if recording and event == "open":
        opened_files.append(str(args[0]))


sys.addaudithook(note_opened_files)


def run_scan(logs):
    return scan(logs, load_config(), Locations.load(DEFAULT_LOCATIONS))


def test_detector_code_never_imports_the_scorer_or_simulator():
    for path in DETECTOR:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.ImportFrom):
                names = [node.module or ""] + [n.name for n in node.names]
            elif isinstance(node, ast.Import):
                names = [n.name for n in node.names]
            for name in names:
                assert "scoring" not in name and "simulator" not in name, f"{path.name} imports {name}"


def test_scan_never_opens_the_answer_key(simulated):
    """Python itself reports every file opened, so nothing can slip past."""
    global recording
    opened_files.clear()
    recording = True
    try:
        run_scan(simulated[0] / "logs")
    finally:
        recording = False
    assert any(name.endswith("auth.log") for name in opened_files)      # the recorder works
    assert not [name for name in opened_files if "answer" in name.lower()]


def test_results_do_not_change_when_the_answer_key_is_gone_or_wrong(simulated, tmp_path):
    folder, _ = simulated
    shutil.copytree(folder / "logs", tmp_path / "logs")
    without_key = run_scan(tmp_path / "logs")
    (tmp_path / "logs" / "answer_key.json").write_text(json.dumps({"attacks": "all lies"}))
    with_lies = run_scan(tmp_path / "logs")
    assert run_scan(folder / "logs") == without_key == with_lies
