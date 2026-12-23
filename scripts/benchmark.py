"""Score the detector on many simulated companies instead of just one.

    python scripts/benchmark.py                 100 companies
    python scripts/benchmark.py --count 20      fewer, faster

One demo run hides only a handful of attacks per rule, so its score swings a lot
with luck. This gives a steadier answer.
"""

import argparse
import json
import sys
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nightshift.config import DEFAULT_LOCATIONS, load_config  # noqa: E402
from nightshift.engine import scan  # noqa: E402
from nightshift.geo import Locations  # noqa: E402
from nightshift.scoring import STYLES, score  # noqa: E402
from nightshift.simulator import simulate  # noqa: E402


def run_one(seed):
    """Simulate, scan and score one company. Each seed is independent of the others."""
    with tempfile.TemporaryDirectory() as folder:
        simulate(folder, seed=seed)
        result = scan(Path(folder) / "logs", load_config(), Locations.load(DEFAULT_LOCATIONS))
        key = json.loads((Path(folder) / "answer_key" / "answer_key.json").read_text(encoding="utf-8"))
    return score(result, key)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--first-seed", type=int, default=1001)
    parser.add_argument("--count", type=int, default=100)
    options = parser.parse_args()

    seeds = range(options.first_seed, options.first_seed + options.count)
    with ProcessPoolExecutor() as pool:         # one worker per CPU core
        cards = list(pool.map(run_one, seeds))

    rules, styles, reasons = {}, Counter(), Counter()
    for card in cards:
        for rule in card["rules"]:
            if rule["status"] == "on":
                rules.setdefault(rule["title"], Counter()).update(
                    {k: rule[k] for k in ("hidden", "caught", "false_alarms", "side_alerts", "alerts")})
        for style in STYLES:
            styles[style, "hidden"] += card["by_style"][style]["hidden"]
            styles[style, "caught"] += card["by_style"][style]["caught"]
        reasons.update((v["why"] for v in card["verdicts"].values() if v["verdict"] == "false alarm"))

    total = sum(rules.values(), Counter())
    print(f"{options.count} simulated fortnights, seeds {options.first_seed} to "
          f"{options.first_seed + options.count - 1}\n")
    print("| Rule | Hidden | Caught | Catch rate | False alarms | Alerts that were real |")
    print("| --- | ---: | ---: | ---: | ---: | ---: |")
    for title, c in [*rules.items(), ("**Total**", total)]:
        real = f"{(c['alerts'] - c['false_alarms']) / c['alerts']:.0%}" if c["alerts"] else "n/a"
        rate = f"{c['caught'] / c['hidden']:.0%}" if c["hidden"] else "n/a"
        print(f"| {title} | {c['hidden']} | {c['caught']} | {rate} | {c['false_alarms']} | {real} |")
    print("\n| Attack style | Hidden | Caught | Catch rate |\n| --- | ---: | ---: | ---: |")
    for style in STYLES:
        hidden, caught = styles[style, "hidden"], styles[style, "caught"]
        print(f"| {style} | {hidden} | {caught} | {caught / hidden:.0%} |")
    print("\nWhat the false alarms really were:")
    for why, count in reasons.most_common():
        print(f"  {count:>4}  {why}")


if __name__ == "__main__":
    main()
