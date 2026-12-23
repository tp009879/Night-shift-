"""Ordinary life at the company: work, typos, travel, robots and internet noise.

Also the "decoys": innocent events that look suspicious. They are written down
in the answer key so a false alarm can be explained, not so it can be excused.
"""

from datetime import timedelta

from . import company


def simulate_normal(world):
    plan_trips(world)
    for day in range(world.days):
        for person in world.staff:
            if person.role == "night":
                night_shift(world, person, day)
            elif is_workday(world, day):
                work_day(world, person, day)
        robots(world, day)
        internet_noise(world, day)
        on_call(world, day)
    new_starters(world)
    decoys(world)


def is_workday(world, day):
    return (world.start + timedelta(days=day)).weekday() < 5


def login(world, time, writer, host, person_or_name, ip, typo_rate=0.0, method="password"):
    """One login, sometimes with a typo or two first."""
    name = getattr(person_or_name, "username", person_or_name)
    while world.rng.random() < typo_rate:
        writer.login_fail(time, host, name, ip)
        time += timedelta(seconds=world.rng.uniform(4, 25))
    writer.login_ok(time, host, name, ip, method)
    return time


# ---------------------------------------------------------------- everyday work

def plan_trips(world):
    """A few people work abroad for some days, with time to fly there and back."""
    travellers = world.rng.sample([p for p in world.staff if p.role == "office"], 4)
    for person in travellers:
        city = world.rng.choice(company.TRAVEL_CITIES)
        ip = company.address_in(city, world.rng)
        first = world.rng.randint(1, max(1, world.days - 4))
        for day in range(first, first + world.rng.randint(2, 4)):
            person.trips[day] = (city, ip)


def work_day(world, person, day):
    rng = world.rng
    if rng.random() < 0.06:          # holiday or sick
        return
    start = world.at(day, rng.gauss(8.6, 0.6))
    abroad = person.trips.get(day)
    if abroad:
        ip, remote = abroad[1], True
        start += timedelta(hours=2)
    else:
        remote = rng.random() < 0.3
        ip = person.home_ip if remote else person.desk_ip

    # Morning sign-in, then a few more through the day.
    host = "RDS-01" if remote else "FS-01"
    login(world, start, world.windows, host, person, ip, person.typo_rate)
    for _ in range(rng.randint(1, 4)):
        time = start + timedelta(hours=rng.uniform(0.5, 8))
        login(world, time, world.windows, host, person, ip, person.typo_rate / 2)

    if person.role in ("engineer", "it"):
        for _ in range(rng.randint(1, 4)):
            time = start + timedelta(hours=rng.uniform(0.2, 8.5))
            engineer_session(world, person, ip, time)


def engineer_session(world, person, ip, time):
    """SSH to the bastion, then hop to an inner server and maybe use sudo."""
    rng = world.rng
    method = rng.choice(["publickey", "publickey", "password"])
    typos = person.typo_rate if method == "password" else 0
    time = login(world, time, world.linux, "bastion-01", person, ip, typos, method)
    time += timedelta(seconds=rng.uniform(5, 90))
    inner = rng.choice(["web-01", "ship-api-01", "db-01", "build-01"])
    login(world, time, world.linux, inner, person, company.BASTION_IP, method="publickey")
    if rng.random() < 0.5:
        command = rng.choice(["/usr/bin/systemctl restart ship-api", "/usr/bin/apt update",
                              "/usr/bin/journalctl -u nginx", "/usr/bin/less /var/log/syslog"])
        world.linux.sudo(time + timedelta(seconds=rng.uniform(10, 600)), inner, person.username, command)


def night_shift(world, person, day):
    """Depot staff who really do work 22:00 to 06:00."""
    if world.rng.random() < 0.3:
        return
    start = world.at(day, world.rng.gauss(21.9, 0.2))
    ip = f"192.0.2.{209 + world.staff.index(person) % 12}"
    for hours in (0, world.rng.uniform(1, 4), world.rng.uniform(4, 7.5)):
        login(world, start + timedelta(hours=hours), world.windows, "FS-01", person, ip, person.typo_rate)


def on_call(world, day):
    """Now and then an engineer is woken up to fix something."""
    if world.rng.random() < 0.2:
        engineer = world.rng.choice([p for p in world.staff if p.role == "engineer" and day not in p.trips])
        time = world.at(day, world.rng.uniform(0.5, 5))
        engineer_session(world, engineer, engineer.home_ip, time)
        world.decoy("on_call", "An on-call engineer really did log in at night.",
                    time, time + timedelta(minutes=15), [engineer.home_ip], [engineer.username])


def robots(world, day):
    """Backup jobs, deploys, cron and Windows services."""
    rng = world.rng
    for hour in range(0, 24, 3):
        for host in ("db-01", "ship-api-01"):
            login(world, world.at(day, hour + rng.uniform(0, 0.02)), world.linux, host,
                  "svc-backup", company.BACKUP_SERVER_IP, method="publickey")
    for _ in range(rng.randint(1, 5) if is_workday(world, day) else 0):
        login(world, world.at(day, rng.uniform(9, 17)), world.linux, "ship-api-01",
              "svc-deploy", company.DEPLOY_SERVER_IP, method="publickey")
    for host in company.LINUX_HOSTS:
        for hour in range(0, 24, 2):
            time, pid = world.at(day, hour) + timedelta(minutes=17, seconds=1), world.linux.new_pid()
            opened = "pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)"
            world.linux.add(time, host, "CRON", opened, pid)
            world.linux.add(time, host, "CRON", "pam_unix(cron:session): session closed for user root", pid)
    for host in company.WINDOWS_HOSTS:
        for _ in range(12):
            world.windows.service_noise(world.at(day, rng.uniform(0, 24)), host)


def internet_noise(world, day):
    """Random scanners knock on every public server. A few tries, then gone."""
    rng = world.rng
    for _ in range(rng.randint(8, 20)):
        ip = company.far_address(rng)
        time = world.at(day, rng.uniform(0, 24))
        host = rng.choice(company.INTERNET_FACING_LINUX)
        for _ in range(rng.randint(1, 5)):
            user = rng.choice(["root", "admin", "test", "ubuntu", "oracle", "git", "pi"])
            world.linux.login_fail(time, host, user, ip, known=(user == "root"))
            time += timedelta(seconds=rng.uniform(2, 40))


def new_starters(world):
    """HR hires people. They get ordinary groups, not admin."""
    for name in world.rng.sample(["kwhitlock", "lsaltmarsh", "mdrury", "npoole"], 2):
        time = world.at(world.random_workday(world.rng), world.rng.uniform(9, 16))
        world.windows.create_account(time, "DC-01", "epryce", name)
        world.windows.add_to_group(time + timedelta(minutes=2), "DC-01", name, "Office Staff")


# ---------------------------------------------------------------------- decoys

def decoys(world):
    forgotten_password(world)
    forgotten_password(world)
    broken_service_account(world)
    password_expiry_morning(world)
    personal_vpn(world)
    real_new_sysadmin(world)


def forgotten_password(world):
    rng = world.rng
    person = rng.choice([p for p in world.staff if p.role == "office"])
    start = time = world.at(world.random_workday(rng), rng.uniform(8, 11))
    for _ in range(rng.randint(4, 9)):
        world.windows.login_fail(time, "FS-01", person.username, person.desk_ip)
        time += timedelta(seconds=rng.uniform(8, 60))
    world.windows.login_ok(time, "FS-01", person.username, person.desk_ip)
    world.decoy("forgotten_password", "Someone forgot their password, then remembered it.",
                start, time, [person.desk_ip], [person.username])


def broken_service_account(world):
    """A scheduled job still using last month's password."""
    rng = world.rng
    day = world.random_workday(rng)
    for _ in range(3):
        start = time = world.at(day, rng.uniform(0, 23))
        for _ in range(rng.randint(5, 16)):
            world.windows.login_fail(time, "FS-01", "svc-reports", "192.0.2.142")
            time += timedelta(seconds=rng.uniform(5, 60))
        world.decoy("broken_service_account", "A scheduled job kept retrying an expired password.",
                    start, time, ["192.0.2.142"], ["svc-reports"])


def password_expiry_morning(world):
    """Passwords expired overnight, and everyone on the VPN shares one address."""
    rng = world.rng
    people = rng.sample([p for p in world.staff if p.role == "office"], rng.randint(5, 13))
    start = time = world.at(world.random_workday(rng), 8.4)
    for person in people:
        moment = time
        for _ in range(rng.randint(1, 3)):
            world.windows.login_fail(moment, "FS-01", person.username, company.VPN_GATEWAY_IP)
            moment += timedelta(seconds=rng.uniform(8, 40))
        world.windows.login_ok(moment, "FS-01", person.username, company.VPN_GATEWAY_IP)
        time += timedelta(seconds=rng.uniform(30, 300))
    world.decoy("password_expiry", "Passwords expired, so many VPN users mistyped on one shared address.",
                start, time + timedelta(minutes=2), [company.VPN_GATEWAY_IP], [p.username for p in people])


def personal_vpn(world):
    """Someone turns on a privacy VPN and appears to jump countries."""
    rng = world.rng
    person = rng.choice([p for p in world.staff if p.role == "office" and not p.trips])
    city = rng.choice(["Amsterdam", "Frankfurt", "Stockholm", "Paris"])
    ip = company.address_in(city, rng)
    start = world.at(world.random_workday(rng), rng.uniform(18, 20))
    end = start + timedelta(minutes=rng.uniform(5, 120))
    world.windows.login_ok(start, "RDS-01", person.username, person.home_ip)
    world.windows.login_ok(end, "RDS-01", person.username, ip)
    world.decoy("personal_vpn", f"An employee switched on a privacy VPN that exits in {city}.",
                start, end, [person.home_ip, ip], [person.username])


def real_new_sysadmin(world):
    """IT hires a real administrator and sets them up."""
    rng = world.rng
    start = world.at(world.random_workday(rng), rng.uniform(9, 13))
    end = start + timedelta(minutes=rng.uniform(3, 240))
    world.windows.create_account(start, "DC-01", "epryce", "ostrand")
    world.windows.grant_admin(end, "DC-01", "epryce", "ostrand")
    world.decoy("real_new_sysadmin", "IT set up a genuine new administrator.",
                start, end, [], ["ostrand", "epryce"])
