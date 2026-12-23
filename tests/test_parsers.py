import json
import random
from datetime import datetime, timezone

import pytest

from nightshift.event import ACCOUNT_CREATED, GROUP_ADDED, LOGIN_FAILURE, LOGIN_SUCCESS
from nightshift.parsers import MAX_LINE_BYTES, linux, read_logs, windows
from nightshift.parsers.common import BadLine

NEWEST = datetime(2026, 11, 15, tzinfo=timezone.utc)
HEADER = ("TimeCreated,EventID,Computer,SubjectUserName,TargetUserName,TargetDomainName,TargetSid,"
          "MemberName,MemberSid,LogonType,IpAddress,IpPort,Status,SubStatus")


def sshd(message, stamp="Nov  4 08:15:01"):
    return linux.parse_line(f"{stamp} web-01 sshd[812]: {message}", "auth.log", 1, NEWEST)


def row(line):
    return windows.parse_line(line, "events.csv", 2, windows.parse_header(HEADER))


# ------------------------------------------------------------------- Linux

def test_failed_password():
    [event] = sshd("Failed password for root from 203.0.113.9 port 4242 ssh2")
    assert (event.kind, event.user, event.ip, event.host) == (LOGIN_FAILURE, "root", "203.0.113.9", "web-01")
    assert event.time == datetime(2026, 11, 4, 8, 15, 1, tzinfo=timezone.utc)


def test_invalid_user_is_counted_once_not_twice():
    assert sshd("Invalid user oracle from 203.0.113.9 port 4242") == []
    [event] = sshd("Failed password for invalid user oracle from 203.0.113.9 port 4242 ssh2")
    assert event.user == "oracle"


def test_accepted_key_with_fingerprint_and_ipv6():
    [event] = sshd("Accepted publickey for bob from 2001:db8:1::7 port 4242 ssh2: ED25519 SHA256:abc+/")
    assert (event.kind, event.user, event.ip) == (LOGIN_SUCCESS, "bob", "2001:db8:1::7")


def test_iso_timestamps_are_converted_to_utc():
    line = "2026-11-04T10:15:01.123456+02:00 build-01 sshd-session[9]: Failed password for bob from 203.0.113.9 port 1 ssh2"
    [event] = linux.parse_line(line, "auth.log", 1, NEWEST)
    assert event.time == datetime(2026, 11, 4, 8, 15, 1, 123456, tzinfo=timezone.utc)


def test_repeated_message_becomes_several_failures():
    line = "message repeated 4 times: [ Failed password for root from 203.0.113.9 port 4242 ssh2]"
    assert len(sshd(line)) == 4


def test_silly_repeat_count_is_capped():
    line = "message repeated 99999999999999999999 times: [ Failed password for root from 203.0.113.9 port 4242 ssh2]"
    assert len(sshd(line)) == linux.MAX_REPEATS


def test_username_cannot_forge_another_ip():
    [event] = sshd("Failed password for invalid user admin from 192.0.2.10 port 22 ssh2 "
                   "from 203.0.113.9 port 4242 ssh2")
    assert event.ip == "203.0.113.9"
    assert event.user == "admin from 192.0.2.10 port 22 ssh2"


def test_clients_probing_for_login_methods_are_not_failures():
    assert sshd("Failed none for bob from 203.0.113.9 port 4242 ssh2") == []


def test_account_and_group_lines():
    def parse(program, message):
        return linux.parse_line(f"Nov  4 08:15:01 db-01 {program}[5]: {message}", "auth.log", 1, NEWEST)

    [created] = parse("useradd", "new user: name=eve, UID=1101, GID=1101, home=/home/eve, shell=/bin/bash, from=/dev/pts/1")
    assert (created.kind, created.user) == (ACCOUNT_CREATED, "eve")
    [added] = parse("usermod", "add 'eve' to group 'sudo'")
    assert (added.kind, added.user, added.group) == (GROUP_ADDED, "eve", "sudo")
    assert parse("usermod", "add 'eve' to shadow group 'sudo'") == []
    [added] = parse("gpasswd", "user eve added by root to group sudo")
    assert (added.user, added.group, added.actor) == ("eve", "sudo", "root")


def test_missing_year_handles_new_year():
    january = datetime(2027, 1, 3, tzinfo=timezone.utc)
    assert linux.guess_year(12, 30, 1, 0, 0, january).year == 2026
    assert linux.guess_year(1, 2, 1, 0, 0, january).year == 2027
    with pytest.raises(BadLine):
        linux.guess_year(2, 29, 1, 0, 0, january)      # 2027 and 2026 have no 29 February


# ----------------------------------------------------------------- Windows

def test_windows_success_and_failure():
    [ok] = row("2026-11-04T08:15:01.1234567Z,4624,RDS-01.corp.example,-,CORP\\Bob,CORP,S-1-5-21-1,-,-,10,203.0.113.9,5,-,-")
    assert (ok.kind, ok.user, ok.ip, ok.host) == (LOGIN_SUCCESS, "bob", "203.0.113.9", "RDS-01")
    [failed] = row("2026-11-04T08:15:01Z,4625,FS-01,-,bob@corp.example,CORP,S-1-0-0,-,-,3,::ffff:203.0.113.9,5,0xC000006D,0xC000006A")
    assert (failed.kind, failed.user, failed.ip) == (LOGIN_FAILURE, "bob", "203.0.113.9")


def test_windows_ignores_services_and_computers():
    assert row("2026-11-04T08:15:01Z,4624,DC-01,-,SYSTEM,NT AUTHORITY,S-1-5-18,-,-,5,-,-,-,-") == []
    assert row("2026-11-04T08:15:01Z,4624,DC-01,-,FS-01$,CORP,S-1-5-21-9,-,-,3,192.0.2.9,-,-,-") == []


def test_windows_group_change_names_the_member_not_the_group():
    [event] = row('2026-11-04T08:15:01Z,4728,DC-01,it1,Domain Admins,CORP,S-1-5-21-512,"CN=Eve Smith,OU=Staff,DC=x",S-1-5-21-77,-,-,-,-,-')
    assert (event.kind, event.user, event.group) == (GROUP_ADDED, "eve smith", "Domain Admins")
    assert (event.account_id, event.actor) == ("S-1-5-21-77", "it1")


# ----------------------------------------------------------- bad input

def test_simulated_logs_every_broken_line_is_counted(simulated):
    folder, _ = simulated
    key = json.loads((folder / "answer_key" / "answer_key.json").read_text())
    events, reports = read_logs(folder / "logs")
    assert sum(r.bad for r in reports) == key["broken_lines"] > 0
    assert len(events) > 1000
    assert {e.time.year for e in events} == {2026}
    assert all(r.lines == r.used + r.ignored + r.bad for r in reports)


def test_unclosed_quote_only_costs_one_line(tmp_path):
    good = "2026-11-04T08:15:01Z,4625,FS-01,-,bob,CORP,S,-,-,3,203.0.113.9,5,-,-"
    (tmp_path / "events.csv").write_text("\ufeff" + "\r\n".join([HEADER, good, '"oops,4625', good]) + "\r\n", encoding="utf-8")
    events, [report] = read_logs(tmp_path)
    assert (len(events), report.bad, report.bad_line_numbers) == (2, 1, [3])


def test_huge_line_is_skipped(tmp_path):
    good = b"Nov  4 08:15:01 web-01 sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n"
    (tmp_path / "auth.log").write_bytes(good + b"A" * (MAX_LINE_BYTES * 3) + b"\n" + good)
    events, [report] = read_logs(tmp_path)
    assert (len(events), report.bad, report.lines) == (2, 1, 3)


def test_one_wild_date_does_not_shift_the_missing_years(tmp_path):
    iso = "2026-11-0{}T08:00:00+00:00 a sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n"
    (tmp_path / "a.log").write_text(iso.format(4) + iso.format(5) + iso.format(5).replace("2026", "2099"))
    (tmp_path / "b.log").write_text("Nov  4 08:15:01 b sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n")
    events, _ = read_logs(tmp_path)
    assert [e.time.year for e in events if e.host == "b"] == [2026]


def test_impossible_years_do_not_crash_year_guessing(tmp_path):
    line = "9999-12-31T23:59:59+00:00 a sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n"
    (tmp_path / "a.log").write_text(line * 2)
    (tmp_path / "b.log").write_text("Nov  4 08:15:01 b sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n")
    events, reports = read_logs(tmp_path)
    assert (len(events), reports[0].bad) == (1, 2)


def test_random_damage_never_crashes_the_reader(simulated, tmp_path):
    """Flip bytes all over real files and make sure every line is still accounted for."""
    folder, _ = simulated
    rng = random.Random(5)
    for source in ["linux/web-01/auth.log", "linux/bastion-01/auth.log", "windows/security_events.csv"]:
        data = bytearray((folder / "logs" / source).read_bytes()[:120_000])
        for _ in range(6000):
            data[rng.randrange(400, len(data))] = rng.randrange(256)
        (tmp_path / source.replace("/", "_")).write_bytes(data)
    (tmp_path / "noise.log").write_bytes(rng.randbytes(50_000))
    (tmp_path / "noise.csv").write_bytes(rng.randbytes(50_000))
    (tmp_path / "empty.csv").write_bytes(b"")
    _, reports = read_logs(tmp_path)
    assert sum(r.bad for r in reports) > 100
    assert all(r.lines == r.used + r.ignored + r.bad for r in reports)


def test_nasty_dates_are_bad_lines_not_crashes():
    tail = ",4624,DC-01,-,bob,CORP,S,-,-,3,-,-,-,-"
    for stamp in ["0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-14:00", "2026-13-01T00:00:00Z", ""]:
        with pytest.raises(BadLine):
            row(stamp + tail)
