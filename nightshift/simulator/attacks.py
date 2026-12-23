"""The hidden attacks, and what the answer key says about each one.

Every attack comes in up to three styles: "loud", "moderate" and "stealthy".
The timings are drawn from ranges that describe attackers. They were NOT picked
by looking at the detection thresholds, so some attacks will be missed.
"""

from datetime import timedelta

from . import company

COMMON_LOGINS = ["root", "admin", "test", "oracle", "postgres", "ubuntu", "deploy"]


def simulate_attacks(world):
    for style in ("loud", "moderate", "stealthy"):
        brute_force(world, style)
        password_spray(world, style)
        break_in(world, style)
        impossible_travel(world, style)
        new_admin(world, style)
    log_poisoning(world)
    full_intrusion(world)
    off_hours_login(world)
    off_hours_login(world)


def pick_target(world):
    """Attack a public Linux or Windows server."""
    if world.attack_rng.random() < 0.5:
        return world.linux, world.attack_rng.choice(company.INTERNET_FACING_LINUX)
    return world.windows, world.attack_rng.choice(company.INTERNET_FACING_WINDOWS)


def random_time(world, last_day_offset=1):
    rng = world.attack_rng
    return world.at(rng.randint(0, world.days - 1 - last_day_offset), rng.uniform(0, 24))


def pick_victim(world):
    """A staff member who is not travelling and has not been attacked already."""
    choices = [p for p in world.staff
               if p.role in ("office", "engineer") and not p.trips and p.username not in world.used_victims]
    person = world.attack_rng.choice(choices)
    world.used_victims.add(person.username)
    return person


def expect(rule, ips, users, start, end):
    """One line of the answer key: which rule should have caught this."""
    return {"rule": rule, "ips": sorted(set(ips)), "users": sorted(set(users)), "start": start, "end": end}


GUESSING_STYLES = {
    # style: (fewest tries, most tries, shortest gap in seconds, longest gap)
    "loud": (40, 200, 1, 6),
    "moderate": (15, 40, 10, 45),
    "stealthy": (40, 80, 240, 1200),
}


def guess_passwords(world, writer, host, ip, users, time, style, known):
    """Guess again and again. Returns the time after the last guess."""
    rng = world.attack_rng
    fewest, most, shortest, longest = GUESSING_STYLES[style]
    tries = rng.randint(fewest, most)
    while tries > 0:
        repeats = rng.randint(2, 5) if style == "loud" and rng.random() < 0.15 else 1
        ip_now = ip if isinstance(ip, str) else rng.choice(ip)
        writer.login_fail(time, host, rng.choice(users), ip_now, known=known, repeats=repeats)
        tries -= repeats
        time += timedelta(seconds=rng.uniform(shortest, longest))
    return time


def brute_force(world, style):
    """Guess many passwords for one to three accounts and never get in."""
    rng = world.attack_rng
    writer, host = pick_target(world)
    if writer.platform == "linux":
        users, known = rng.sample(COMMON_LOGINS[1:], rng.randint(1, 3)), False
    else:
        users, known = ["administrator"], True
    ips = [company.far_address(rng)]
    story = f"Guessed passwords for {', '.join(users)} on {host}, without success."
    pace = style
    if style == "stealthy" and rng.random() < 0.5:
        # Stay quiet by using many addresses instead of going slowly.
        ips = sorted({company.far_address(rng) for _ in range(rng.randint(8, 15))})
        pace = "moderate"
        story += " Spread across many IP addresses."
    start = random_time(world)
    end = guess_passwords(world, writer, host, ips, users, start, pace, known)
    world.attack("brute_force", style, story, [expect("brute_force", ips, users, start, end)])


def password_spray(world, style):
    """Try one or two common passwords against lots of accounts."""
    rng = world.attack_rng
    writer, host = pick_target(world)
    if style == "loud":
        ips, gap, count = [company.far_address(rng)], (2, 20), rng.randint(15, 25)
    elif style == "moderate":
        ips, gap, count = [company.far_address(rng)], (30, 180), rng.randint(10, 20)
    else:
        ips = sorted({company.far_address(rng) for _ in range(rng.randint(3, 6))})
        gap, count = (120, 600), rng.randint(12, 24)
    targets = rng.sample(world.staff, count)
    lucky = rng.choice(targets) if rng.random() < 0.4 else None

    start = time = random_time(world)
    for person in targets:
        ip = rng.choice(ips)
        if person is lucky:
            writer.login_ok(time, host, person.username, ip)
            lucky_hit = expect("success_after_failures", [ip], [person.username], start, time)
        else:
            writer.login_fail(time, host, person.username, ip)
        time += timedelta(seconds=rng.uniform(*gap))

    expected = [expect("password_spraying", ips, [p.username for p in targets], start, time)]
    story = f"Tried a common password on {count} accounts on {host}."
    # If the very first guess worked, no failures came before it to notice.
    if lucky and lucky is not targets[0]:
        expected.append(lucky_hit)
        story += f" It worked for {lucky.username}."
    world.attack("password_spraying", style, story, expected)


def break_in(world, style):
    """Guess one person's password until it works."""
    rng = world.attack_rng
    writer, host = pick_target(world)
    victim, ip = pick_victim(world), company.far_address(rng)
    tries, gap = {
        "loud": (rng.randint(20, 60), (2, 10)),
        "moderate": (rng.randint(6, 14), (10, 60)),
        "stealthy": (rng.randint(8, 15), (300, 900)),
    }[style]
    start = time = random_time(world)
    for _ in range(tries):
        writer.login_fail(time, host, victim.username, ip)
        time += timedelta(seconds=rng.uniform(*gap))
    writer.login_ok(time, host, victim.username, ip)
    users = [victim.username]
    world.attack("break_in", style, f"Guessed {victim.username}'s password on {host} after {tries} tries.", [
        expect("brute_force", [ip], users, start, time),
        expect("success_after_failures", [ip], users, start, time),
    ])


def impossible_travel(world, style):
    """Use a stolen password soon after its owner logged in somewhere else."""
    rng = world.attack_rng
    victim = pick_victim(world)
    if style == "loud":
        ip, minutes = company.far_address(rng), rng.uniform(5, 60)
    elif style == "moderate":
        ip, minutes = company.far_address(rng), rng.uniform(60, 480)
    else:
        # A careful attacker rents an address in a nearby city.
        city = rng.choice([c for c in ("London", "Glasgow", "Cardiff", "Dublin") if c != victim.home_city])
        ip, minutes = company.address_in(city, rng), rng.uniform(5, 30)
    start = world.at(world.random_workday(rng), rng.uniform(17.5, 19))
    end = start + timedelta(minutes=minutes)
    world.windows.login_ok(start, "RDS-01", victim.username, victim.home_ip)
    world.windows.login_ok(end, "RDS-01", victim.username, ip)
    world.attack("impossible_travel", style,
                 f"Used {victim.username}'s stolen password {minutes:.0f} minutes after the real login.",
                 [expect("impossible_travel", [ip], [victim.username], start, end)])


def new_admin(world, style):
    """Make a fresh account, then give it admin rights."""
    rng = world.attack_rng
    minutes = {
        "loud": rng.uniform(0.5, 10),
        "moderate": rng.uniform(15, 90),
        "stealthy": rng.uniform(12 * 60, 72 * 60),
    }[style]
    name = {"loud": "helpdesk2", "moderate": "sysupdate", "stealthy": "svc-printer"}[style]
    writer = rng.choice([world.linux, world.windows])
    host = rng.choice(company.LINUX_HOSTS) if writer is world.linux else "DC-01"
    start = random_time(world, last_day_offset=4)
    end = start + timedelta(minutes=minutes)
    writer.create_account(start, host, "fmbeki", name)
    writer.grant_admin(end, host, "fmbeki", name)
    world.attack("new_admin", style, f"Created {name} on {host}, made it admin {minutes:.0f} minutes later.",
                 [expect("new_admin", [], [name], start, end)])


def log_poisoning(world):
    """Type nasty text as the username, hoping someone's log viewer runs it."""
    rng = world.attack_rng
    ip = company.far_address(rng)
    names = [
        "<script>alert('owned')</script>",
        "\"><img src=x onerror=alert(1)>",
        "admin from 192.0.2.10 port 22 ssh2",   # tries to frame an office computer
    ]
    start = time = random_time(world)
    for _ in range(rng.randint(24, 45)):
        world.linux.login_fail(time, "web-01", rng.choice(names), ip, known=False)
        time += timedelta(seconds=rng.uniform(2, 12))
    world.attack("log_poisoning", "loud", "Guessed passwords using usernames that contain code.",
                 [expect("brute_force", [ip], names, start, time)])


def full_intrusion(world):
    """The whole story: guess a password, get in, add a hidden admin account."""
    rng = world.attack_rng
    engineer = rng.choice([p for p in world.staff if p.role == "engineer"
                           and p.username not in world.used_victims])
    world.used_victims.add(engineer.username)
    ip, user = company.far_address(rng), engineer.username
    start = time = random_time(world)
    for _ in range(rng.randint(25, 70)):
        world.linux.login_fail(time, "bastion-01", user, ip)
        time += timedelta(seconds=rng.uniform(2, 15))
    entry = time
    world.linux.login_ok(entry, "bastion-01", user, ip)
    created = entry + timedelta(minutes=rng.uniform(2, 20))
    world.linux.create_account(created, "bastion-01", user, "sysbackup")
    promoted = created + timedelta(minutes=rng.uniform(0.5, 30))
    world.linux.grant_admin(promoted, "bastion-01", user, "sysbackup")
    world.attack("full_intrusion", "loud", f"Broke into {user}'s account, then added a hidden admin.", [
        expect("brute_force", [ip], [user], start, entry),
        expect("success_after_failures", [ip], [user], start, entry),
        expect("new_admin", [], ["sysbackup"], created, promoted),
    ])


def off_hours_login(world):
    """A stolen password used while its owner sleeps, from a nearby address."""
    rng = world.attack_rng
    victim = pick_victim(world)
    ip = company.address_in(victim.home_city, rng)
    start = world.at(rng.randint(1, world.days - 2), rng.uniform(1, 4.5))
    end = start + timedelta(minutes=rng.uniform(5, 40))
    for time in (start, end):
        world.windows.login_ok(time, "RDS-01", victim.username, ip)
    world.attack("off_hours_login", "moderate", f"Used {victim.username}'s stolen password in the middle of the night.",
                 [expect("off_hours_login", [ip], [victim.username], start, end)])
