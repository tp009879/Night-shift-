"""Run the whole simulation and write the files.

    <output>/logs/linux/<host>/auth.log
    <output>/logs/windows/security_events.csv
    <output>/answer_key/answer_key.json      kept away from the logs on purpose
"""

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import company
from .attacks import simulate_attacks
from .normal import simulate_normal
from .writers import WINDOWS_COLUMNS, LinuxWriter, WindowsWriter

# A Monday. In November Liverpool is on GMT, so UTC times match office clocks.
START = datetime(2026, 11, 2, tzinfo=timezone.utc)
MINIMUM_DAYS = 7


class World:
    """Everything the simulation shares: the clock, the people and the logs."""

    def __init__(self, seed, days):
        # Separate dice for each part, so changing the attacks does not
        # reshuffle everybody's ordinary working day.
        self.rng = random.Random(f"{seed}-normal")
        self.attack_rng = random.Random(f"{seed}-attacks")
        self.start = START
        self.days = days
        self.staff = company.build_staff(random.Random(f"{seed}-staff"))
        self.linux = LinuxWriter(random.Random(f"{seed}-linux"))
        self.windows = WindowsWriter(random.Random(f"{seed}-windows"))
        self.used_victims = set()
        self.attacks = []
        self.decoys = []

    def at(self, day, hour):
        return self.start + timedelta(days=day, hours=hour)

    def random_workday(self, rng):
        return rng.choice([d for d in range(self.days - 1)
                           if (self.start + timedelta(days=d)).weekday() < 5])

    def attack(self, kind, style, story, expected):
        self.attacks.append({"kind": kind, "style": style, "story": story, "expected": expected})

    def decoy(self, kind, story, start, end, ips, users):
        self.decoys.append({"kind": kind, "story": story, "start": start, "end": end, "ips": ips, "users": users})


def simulate(output_dir, seed=7, days=14):
    """Write the logs and the answer key. Returns a short summary."""
    if days < MINIMUM_DAYS:
        raise ValueError(f"the simulation needs at least {MINIMUM_DAYS} days")
    world = World(seed, days)
    simulate_normal(world)
    simulate_attacks(world)

    output_dir = Path(output_dir)
    damage = random.Random(f"{seed}-damage")
    total = broken = 0
    for host, entries in world.linux.lines.items():
        lines, bad = damaged([line for _, line in sorted(entries, key=lambda e: e[0])], damage, "linux")
        write_lines(output_dir / "logs" / "linux" / host / "auth.log", lines)
        total, broken = total + len(lines), broken + bad
    rows, bad = damaged([row for _, row in sorted(world.windows.rows, key=lambda e: e[0])], damage, "windows")
    write_lines(output_dir / "logs" / "windows" / "security_events.csv", [",".join(WINDOWS_COLUMNS)] + rows)
    total, broken = total + len(rows), broken + bad

    write_answer_key(output_dir / "answer_key" / "answer_key.json", world, seed, broken)
    return {"log_lines": total, "broken_lines": broken, "attacks": len(world.attacks),
            "decoys": len(world.decoys), "seed": seed, "days": days}


def damaged(lines, rng, platform):
    """Real logs get cut off and corrupted. Slip in a few broken lines."""
    if platform == "linux":
        junk = ["Nov 32 25:61:00 web-01 sshd[1]: Failed password", "\ufffd\ufffd\x00\x07garbage", "Nov  4 08:1"]
    else:
        junk = ["2026-11-05T09:1", "not-a-date,4624,DC-01,-,-,-,-,-,-,3,-,-,-,-", '"unclosed,4625']
    lines = list(lines)
    count = rng.randint(2, 5)
    for _ in range(count):
        lines.insert(rng.randint(0, len(lines)), rng.choice(junk))
    return lines, count


def write_lines(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def write_answer_key(path, world, seed, broken):
    world.attacks.sort(key=lambda a: a["expected"][0]["start"])
    for number, attack in enumerate(world.attacks, start=1):
        attack["id"] = f"ATTACK-{number:02d}"
    world.decoys.sort(key=lambda d: d["start"])
    key = {
        "company": company.NAME, "seed": seed, "days": world.days, "broken_lines": broken,
        "attacks": world.attacks, "decoys": world.decoys,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(key, indent=2, default=lambda t: t.isoformat()) + "\n", encoding="utf-8", newline="\n")
