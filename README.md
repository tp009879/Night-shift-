# NightShift

[![tests](https://github.com/tp009879/Night-shift-/actions/workflows/tests.yml/badge.svg)](https://github.com/tp009879/Night-shift-/actions/workflows/tests.yml)

NightShift reads Linux and Windows login logs, catches five kinds of attack, and explains each one in plain English. It then marks its own work against a hidden answer key and shows what it missed.

![The dashboard on a computer. Each row is one night, and lit windows mark the hours when alerts started.](docs/screenshots/desktop.png)

| Timeline | An alert | Scorecard |
| --- | --- | --- |
| ![Timeline on a phone](docs/screenshots/phone-nights.png) | ![Alert details on a phone](docs/screenshots/phone-alert.png) | ![Scorecard on a phone](docs/screenshots/phone-scorecard.png) |

## Run it

You need Python 3.11 or newer. There is nothing to install.

```
git clone https://github.com/tp009879/Night-shift-.git
cd Night-shift-
python -m nightshift demo
```

Then open `output/dashboard.html`. It works offline and on a phone. On some computers the command is `python3` instead of `python`. To see the result without running anything, download [the sample dashboard](docs/sample-dashboard.html).

The demo runs four steps, which you can also run one at a time:

| Command | What it does |
| --- | --- |
| `python -m nightshift simulate` | Makes two weeks of fake logs with hidden attacks, plus an answer key |
| `python -m nightshift scan` | Reads the logs and raises alerts |
| `python -m nightshift score` | Compares the alerts with the answer key |
| `python -m nightshift report` | Builds the dashboard |

Try `--seed 8` with `simulate` or `demo` for a different fortnight. Detection thresholds are in [`config.toml`](config.toml).

To run the tests: `python -m pip install pytest`, then `python -m pytest`.

## What it catches

| Rule | The sign it looks for | MITRE ATT&CK |
| --- | --- | --- |
| Brute force | One address fails over and over on a few accounts | T1110.001 |
| Password spraying | One address tries many accounts, a few times each | T1110.003 |
| Success after many failures | A login works right after a pile of failures | T1078, T1110 |
| Impossible travel | One account logs in from two places too far apart | T1078 |
| New account given admin | An account becomes admin soon after being created | T1098.007, T1136 |
| Off-hours login | Not written yet. This one is my exercise | |

Every alert has a severity, an explanation, a next step, and the log lines that prove it.

## How well it works

These are the real results. The thresholds were set before the first score and have not been changed since.

**The demo run** (seed 7) caught 14 of 23 attack steps, and 8 of its 25 alerts were false alarms. An attack can have several steps: a break-in is the guessing, then the login that worked.

| Rule | Hidden | Caught | Missed | False alarms |
| --- | ---: | ---: | ---: | ---: |
| Brute force | 8 | 5 | 3 | 2 |
| Password spraying | 3 | 2 | 1 | 1 |
| Success after many failures | 5 | 3 | 2 | 3 |
| Impossible travel | 3 | 2 | 1 | 1 |
| New account given admin | 4 | 2 | 2 | 1 |
| **Total** | **23** | **14** | **9** | **8** |

**One hundred simulated fortnights** give a steadier picture. Run `python scripts/benchmark.py` to repeat this.

| Rule | Hidden | Caught | Catch rate | False alarms | Alerts that were real |
| --- | ---: | ---: | ---: | ---: | ---: |
| Brute force | 800 | 563 | 70% | 178 | 76% |
| Password spraying | 300 | 200 | 67% | 65 | 75% |
| Success after many failures | 520 | 336 | 65% | 269 | 56% |
| Impossible travel | 300 | 171 | 57% | 43 | 92% |
| New account given admin | 400 | 259 | 65% | 31 | 89% |
| **Total** | **2,320** | **1,529** | **66%** | **586** | **76%** |

| Attacker style | Caught |
| --- | ---: |
| Loud | 98% |
| Moderate | 80% |
| Stealthy | 1% |

It catches careless attackers and misses patient ones. Attackers who go slowly, spread out over many addresses, or connect from a nearby city stay under every threshold. Most false alarms come from forgotten passwords, a scheduled job using an old password, and many VPN users sharing one address.

## Limits

- **The scores come from simulated logs.** The same project wrote the attacks and the detector, so expect different results on real data.
- **It looks at one address at a time.** Attacks spread over many addresses get through.
- **It reads saved files.** It does not watch logs live.
- **Windows logs need a specific CSV layout.** The columns are listed in [`writers.py`](nightshift/simulator/writers.py). A plain `Export-Csv` of Windows events does not produce them without some reshaping.
- **IP locations are invented.** Real logs would need a real location database in place of `data/ip_locations.csv`.
- **Times are treated as UTC** unless the log line says otherwise.

## Safety

- NightShift only reads logs. It does not attack, scan or block anything.
- The company, people and hosts are invented. All addresses come from ranges reserved for documentation.
- Attackers choose their usernames, so log text is treated as hostile. It is escaped everywhere, the dashboard contains no JavaScript, and the page tells the browser to refuse scripts. The simulated logs include a script hidden in a username to test this.
- The detector never sees the answer key. [`test_isolation.py`](tests/test_isolation.py) records every file opened during a scan to check.

## Find your way around

| Path | What is there |
| --- | --- |
| `nightshift/simulator/` | The made-up company, its normal days, and the attacks |
| `nightshift/parsers/` | Turns both log formats into one kind of event |
| `nightshift/rules/` | The detection rules, one file each |
| `nightshift/engine.py` | Runs the rules and collects alerts |
| `nightshift/scoring.py` | Marks the alerts against the answer key |
| `nightshift/dashboard/` | Builds the HTML page |
| `STUDY.md` | How it all works in simple words, with interview questions |
| `DECISIONS.md` | Choices made along the way, and why |

## How it was made

NightShift was built with [Claude Code](https://claude.com/claude-code), which wrote the code, tests and documents from my brief. The off-hours login rule is left for me to write myself. The stub is in [`off_hours_login.py`](nightshift/rules/off_hours_login.py).

## License

[MIT](LICENSE). The dashboard fonts are Barlow and Barlow Condensed, used under the [SIL Open Font License](nightshift/dashboard/fonts/OFL.txt).
