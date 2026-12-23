"""The made-up company: Brackwater Logistics, a freight firm in Liverpool.

Every person, host and address here is invented. All IPs come from ranges that
are reserved for documentation (RFC 5737, RFC 3849).
"""

from dataclasses import dataclass, field

NAME = "Brackwater Logistics"
WINDOWS_DOMAIN = "BRACKWATER"

LINUX_HOSTS = ["bastion-01", "web-01", "ship-api-01", "db-01", "build-01"]
INTERNET_FACING_LINUX = ["bastion-01", "web-01"]
# Newer Linux systems write ISO timestamps; older ones leave the year out.
ISO_TIME_HOSTS = {"bastion-01", "build-01"}
WINDOWS_HOSTS = ["DC-01", "FS-01", "RDS-01"]
INTERNET_FACING_WINDOWS = ["RDS-01"]

BASTION_IP = "192.0.2.130"
BACKUP_SERVER_IP = "192.0.2.140"
DEPLOY_SERVER_IP = "192.0.2.141"
VPN_GATEWAY_IP = "192.0.2.193"

# Each city owns sixteen addresses in data/ip_locations.csv.
HOME_BLOCKS = {
    "Liverpool": "198.51.100.0", "Manchester": "198.51.100.16", "Leeds": "198.51.100.32",
    "Glasgow": "198.51.100.48", "London": "198.51.100.64", "Cardiff": "198.51.100.80",
    "Dublin": "198.51.100.96", "Belfast": "198.51.100.112", "Paris": "198.51.100.128",
    "Amsterdam": "198.51.100.144", "Lisbon": "198.51.100.160", "Madrid": "198.51.100.176",
    "Frankfurt": "198.51.100.192", "Stockholm": "198.51.100.208", "Milan": "198.51.100.224",
    "Copenhagen": "198.51.100.240",
}
IPV6_HOMES = {
    "Liverpool": "2001:db8:1", "Manchester": "2001:db8:2", "Leeds": "2001:db8:3",
    "Glasgow": "2001:db8:4", "London": "2001:db8:5", "Cardiff": "2001:db8:6",
}
UK_CITIES = ["Liverpool", "Manchester", "Leeds", "Glasgow", "London", "Cardiff"]
TRAVEL_CITIES = ["Paris", "Amsterdam", "Lisbon", "Madrid", "Frankfurt", "Milan", "Copenhagen"]


def address_in(city, rng):
    """A random address in a city's block (skipping the first and last)."""
    prefix, start = HOME_BLOCKS[city].rsplit(".", 1)
    return f"{prefix}.{int(start) + rng.randint(1, 14)}"


def far_address(rng):
    """A random address in 203.0.113.0/24, the range of faraway hosting firms."""
    return f"203.0.113.{rng.randint(1, 254)}"


@dataclass
class Person:
    username: str
    role: str                    # office, engineer, it, night
    home_city: str
    desk_ip: str
    home_ip: str
    typo_rate: float
    # Days this person is abroad: {day_number: (city, ip)}
    trips: dict = field(default_factory=dict)


STAFF_NAMES = {
    "office": [
        "amarlowe", "bquill", "cfenwick", "dachebe", "ehartnoll", "fcarrow", "gsingleton",
        "hvance", "imorrow", "jpemberton", "kosei", "lbramble", "mtunnard", "nashgrove",
        "obellweather", "ppatel", "rkestrel", "sdunmore", "twinslow", "uokafor",
        "vthistle", "wgarrick",
    ],
    "engineer": ["ychandra", "zholloway", "aredfern", "bnakamura", "csorley", "dlindqvist"],
    "it": ["epryce", "fmbeki"],
    "night": ["gtallow", "hrusk", "iferreira", "jcobb"],
}


def build_staff(rng):
    """Create everyone, with a home city, a desk and a personal typo rate."""
    staff = []
    for role, usernames in STAFF_NAMES.items():
        for username in usernames:
            city = rng.choices(UK_CITIES, weights=[8, 5, 2, 1, 2, 1])[0]
            if rng.random() < 0.25:
                home_ip = f"{IPV6_HOMES[city]}::{rng.randint(0x10, 0xffff):x}"
            else:
                home_ip = address_in(city, rng)
            staff.append(Person(
                username=username,
                role=role,
                home_city=city,
                desk_ip=f"192.0.2.{10 + len(staff)}",
                home_ip=home_ip,
                typo_rate=rng.uniform(0.02, 0.12),
            ))
    return staff
