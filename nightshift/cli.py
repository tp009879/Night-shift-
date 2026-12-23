"""The command line: simulate, scan, score, report, and demo.

Each step saves its result in the output folder, and the next step reads it:

    simulate  ->  logs/ and answer_key/
    scan      ->  scan.json          (reads logs/ only)
    score     ->  scorecard.json     (reads scan.json and answer_key/)
    report    ->  dashboard.html     (reads scan.json and scorecard.json)
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

from .alerts import SEVERITIES, plural
from .config import DEFAULT_CONFIG, DEFAULT_LOCATIONS, ConfigError, load_config
from .safe_text import visible


class Problem(Exception):
    """Something the user can fix. Shown as one friendly line."""


def main(arguments=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")    # old Windows terminals lack some letters
    options = build_parser().parse_args(arguments)
    try:
        options.run(options)
        return 0
    except (Problem, ConfigError, OSError, ValueError) as error:
        print(f"nightshift: {visible(error)}", file=sys.stderr)
        return 2


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python -m nightshift", description="Reads login logs, catches attacks, and explains them in plain English.")
    commands = parser.add_subparsers(title="commands", required=True, metavar="COMMAND")

    def command(name, run, text):
        added = commands.add_parser(name, help=text, description=text)
        added.add_argument("--output", type=Path, default=Path("output"), help="working folder (default: output)")
        added.set_defaults(run=run)
        return added

    def add_simulation_options(added):
        added.add_argument("--seed", type=int, default=7, help="same seed, same logs (default: 7)")
        added.add_argument("--days", type=int, default=14, help="how many days to simulate (default: 14)")

    def add_scan_options(added):
        added.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="settings file (default: config.toml)")

    add_simulation_options(command("simulate", run_simulate, "make fake logs with hidden attacks, plus an answer key"))
    scan = command("scan", run_scan, "read logs and raise alerts")
    add_scan_options(scan)
    scan.add_argument("--logs", type=Path, help="log file or folder to read (default: OUTPUT/logs)")
    command("score", run_score, "compare the alerts with the answer key")
    command("report", run_report, "build the HTML dashboard")
    demo = command("demo", run_demo, "do all four, in order")
    add_simulation_options(demo)
    add_scan_options(demo)
    demo.set_defaults(logs=None)
    return parser


# ----------------------------------------------------------------- commands

def run_simulate(options):
    from .simulator import simulate
    made = simulate(options.output, seed=options.seed, days=options.days)
    print(f"Simulated {plural(made['days'], 'day')} at Brackwater Logistics (seed {made['seed']}): "
          f"{plural(made['log_lines'], 'log line')}, {plural(made['attacks'], 'hidden attack')}.")
    print(f"  Logs:        {options.output / 'logs'}")
    print(f"  Answer key:  {options.output / 'answer_key'}")


def run_scan(options):
    from .engine import scan
    from .geo import Locations
    logs = options.logs or options.output / "logs"
    if not logs.exists():
        raise Problem(f"there are no logs at {logs}. Run the simulate command first, or point --logs at your own.")
    result = scan(logs, load_config(options.config), Locations.load(DEFAULT_LOCATIONS))
    if not result["files"]:
        raise Problem(f"found no .log or .csv files in {logs}")
    save(options.output / "scan.json", result)

    lines, bad = (sum(f[key] for f in result["files"]) for key in ("lines", "bad"))
    print(f"\nScanned {plural(lines, 'line')} in {plural(len(result['files']), 'file')}. "
          f"{plural(bad, 'broken line')} skipped. {plural(len(result['alerts']), 'alert')}:")
    for alert in sorted(result["alerts"], key=lambda a: (SEVERITIES.index(a["severity"]), a["start"])):
        print(f"  {alert['id']}  {alert['severity']:<8}  {alert['start'][:16].replace('T', ' ')}  {visible(alert['title'])}")
    for rule in result["rules"]:
        if rule["status"] == "not written yet":
            print(f"  Rule \"{rule['title']}\" is turned on but not written yet, so it was skipped.")


def run_score(options):
    from .parsers import fingerprint
    from .scoring import as_text, score
    result = load(options.output / "scan.json", "Run the scan command first.")
    key = load(options.output / "answer_key" / "answer_key.json",
               "Scores need simulated logs. Run the simulate command first.")
    if result["logs_fingerprint"] != fingerprint(options.output / "logs"):
        raise Problem("the last scan was not of the logs this answer key belongs to. Run the scan command again.")
    card = score(result, key)
    card["scan_id"] = file_id(options.output / "scan.json")
    save(options.output / "scorecard.json", card)
    print("\nScorecard")
    print(as_text(card))
    if card["missed"]:
        print("\nMissed:")
        for miss in card["missed"]:
            print(f"  {miss['attack']}  {miss['style']:<9} {miss['rule']:<23} {visible(miss['story'])}")


def run_report(options):
    from .dashboard import build_dashboard
    result = load(options.output / "scan.json", "Run the scan command first.")
    card, card_path = None, options.output / "scorecard.json"
    if card_path.exists():
        card = load(card_path, "")
        if card["scan_id"] != file_id(options.output / "scan.json"):
            print("The saved scorecard is from an older scan, so it was left out. Run the score command to refresh it.")
            card = None
    page = options.output / "dashboard.html"
    page.write_text(build_dashboard(result, card), encoding="utf-8", newline="\n")
    print(f"\nDashboard ready: {page}")


def run_demo(options):
    for step in (run_simulate, run_scan, run_score, run_report):
        step(options)


# ------------------------------------------------------------------- files

def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")


def load(path, advice):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise Problem(f"{path} does not exist. {advice}") from error
    except json.JSONDecodeError as error:
        raise Problem(f"{path} is damaged. {advice}") from error


def file_id(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]
