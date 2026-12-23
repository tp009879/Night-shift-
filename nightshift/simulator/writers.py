"""Turn simulated logins into lines that look like the real log formats.

Both writers have the same methods, so an attack can be written once and aimed
at either Linux or Windows.
"""

import csv
import io

from . import company

WINDOWS_COLUMNS = [
    "TimeCreated", "EventID", "Computer", "SubjectUserName", "TargetUserName",
    "TargetDomainName", "TargetSid", "MemberName", "MemberSid", "LogonType",
    "IpAddress", "IpPort", "Status", "SubStatus",
]


class LinuxWriter:
    """Writes sshd, sudo, useradd and usermod lines, one auth.log per host."""

    platform = "linux"

    def __init__(self, rng):
        self.rng = rng
        self.lines = {host: [] for host in company.LINUX_HOSTS}
        self.next_uid = 1100
        self.identities = {}

    def identity(self, user):
        """Each user keeps the same user ID and SSH key fingerprint."""
        if user not in self.identities:
            letters = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz0123456789+/"
            self.identities[user] = (1000 + len(self.identities), "".join(self.rng.choices(letters, k=43)))
        return self.identities[user]

    def new_pid(self):
        return self.rng.randint(900, 65000)

    def add(self, time, host, program, message, pid=None):
        if host in company.ISO_TIME_HOSTS:
            stamp = time.isoformat(timespec="microseconds")
        else:
            stamp = f"{time:%b} {time.day:>2} {time:%H:%M:%S}"
        tag = f"{program}[{pid}]" if pid else program
        self.lines[host].append((time, f"{stamp} {host} {tag}: {message}"))

    def login_ok(self, time, host, user, ip, method="password"):
        port, pid = self.rng.randint(32768, 60999), self.new_pid()
        uid, fingerprint = self.identity(user)
        suffix = f": ED25519 SHA256:{fingerprint}" if method == "publickey" else ""
        self.add(time, host, "sshd", f"Accepted {method} for {user} from {ip} port {port} ssh2{suffix}", pid)
        self.add(time, host, "sshd",
                 f"pam_unix(sshd:session): session opened for user {user}(uid={uid}) by {user}(uid=0)", pid)

    def login_fail(self, time, host, user, ip, known=True, repeats=1):
        port, pid = self.rng.randint(32768, 60999), self.new_pid()
        invalid = "" if known else "invalid user "
        failed = f"Failed password for {invalid}{user} from {ip} port {port} ssh2"
        if not known:
            self.add(time, host, "sshd", f"Invalid user {user} from {ip} port {port}", pid)
        self.add(time, host, "sshd", failed, pid)
        if repeats > 1:
            # rsyslog squashes identical lines into one like this.
            self.add(time, host, "sshd", f"message repeated {repeats - 1} times: [ {failed}]", pid)

    def create_account(self, time, host, actor, name):
        self.next_uid += 1
        uid = self.next_uid
        self.sudo(time, host, actor, f"/usr/sbin/useradd -m {name}")
        self.add(time, host, "useradd",
                 f"new user: name={name}, UID={uid}, GID={uid}, home=/home/{name}, shell=/bin/bash, from=/dev/pts/1", self.new_pid())

    def grant_admin(self, time, host, actor, name):
        self.sudo(time, host, actor, f"/usr/sbin/usermod -aG sudo {name}")
        self.add_to_group(time, host, name, "sudo")

    def add_to_group(self, time, host, name, group):
        pid = self.new_pid()
        self.add(time, host, "usermod", f"add '{name}' to group '{group}'", pid)
        self.add(time, host, "usermod", f"add '{name}' to shadow group '{group}'", pid)

    def sudo(self, time, host, user, command):
        self.add(time, host, "sudo",
                 f"{user:>8} : TTY=pts/1 ; PWD=/home/{user} ; USER=root ; COMMAND={command}")


class WindowsWriter:
    """Writes Windows Security events as rows of one CSV export."""

    platform = "windows"

    def __init__(self, rng):
        self.rng = rng
        self.rows = []
        self.sids = {}

    def sid(self, name):
        """Windows tracks accounts by an ID number (SID), not by name."""
        if name not in self.sids:
            self.sids[name] = f"S-1-5-21-1004336348-1177238915-682003330-{1100 + len(self.sids)}"
        return self.sids[name]

    def add(self, time, event_id, computer, **fields):
        row = dict.fromkeys(WINDOWS_COLUMNS, "-")
        row.update(
            TimeCreated=f"{time:%Y-%m-%dT%H:%M:%S}.{time.microsecond:06d}{self.rng.randint(0, 9)}Z",
            EventID=event_id,
            Computer=f"{computer}.brackwater.example",
            TargetDomainName=company.WINDOWS_DOMAIN,
        )
        row.update(fields)
        buffer = io.StringIO()
        csv.DictWriter(buffer, WINDOWS_COLUMNS, lineterminator="").writerow(row)
        self.rows.append((time, buffer.getvalue()))

    def login_ok(self, time, host, user, ip, method="password"):
        logon_type = 10 if host == "RDS-01" else 3      # 10 = remote desktop, 3 = network
        self.add(time, 4624, host, TargetUserName=user, TargetSid=self.sid(user),
                 LogonType=logon_type, IpAddress=ip, IpPort=self.rng.randint(49152, 65535))

    def login_fail(self, time, host, user, ip, known=True, repeats=1):
        for _ in range(repeats):
            self.add(time, 4625, host, TargetUserName=user, TargetSid="S-1-0-0",
                     LogonType=3, IpAddress=ip, IpPort=self.rng.randint(49152, 65535),
                     Status="0xC000006D", SubStatus="0xC000006A" if known else "0xC0000064")

    def create_account(self, time, host, actor, name):
        self.add(time, 4720, "DC-01", SubjectUserName=actor, TargetUserName=name, TargetSid=self.sid(name))

    def grant_admin(self, time, host, actor, name):
        self.add_to_group(time, "DC-01", name, "Domain Admins", actor)

    def add_to_group(self, time, host, name, group, actor="epryce"):
        # In these events the "target" is the group. The person is the "member",
        # named by directory path, which need not match their login name.
        self.add(time, 4728, "DC-01", SubjectUserName=actor, TargetUserName=group,
                 TargetSid=self.sid("group:" + group),
                 MemberName=f"CN={name},OU=Staff,DC=brackwater,DC=example", MemberSid=self.sid(name))

    def service_noise(self, time, host):
        """Windows logs its own services and computer accounts constantly."""
        if self.rng.random() < 0.5:
            self.add(time, 4624, host, TargetUserName="SYSTEM", TargetDomainName="NT AUTHORITY",
                     TargetSid="S-1-5-18", LogonType=5)
        else:
            self.add(time, 4624, "DC-01", TargetUserName=f"{host}$", LogonType=3,
                     TargetSid=self.sid(host + "$"), IpAddress="192.0.2.135")
