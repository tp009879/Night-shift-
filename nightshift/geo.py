"""Looks up made-up locations for IP addresses and measures distances."""

import csv
import ipaddress
import math
from dataclasses import dataclass


@dataclass(frozen=True)
class Place:
    city: str
    country: str
    latitude: float
    longitude: float

    def __str__(self):
        return f"{self.city}, {self.country}"


class Locations:
    def __init__(self, networks):
        # Most specific network first, so a /28 wins over the /24 around it.
        self.networks = sorted(networks, key=lambda item: item[0].prefixlen, reverse=True)
        self.cache = {}

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8", newline="") as handle:
            rows = csv.DictReader(line for line in handle if not line.startswith("#"))
            return cls([
                (ipaddress.ip_network(row["network"]),
                 Place(row["city"], row["country"], float(row["latitude"]), float(row["longitude"])))
                for row in rows
            ])

    def find(self, ip):
        """The Place for an IP, or None if we have no idea."""
        if ip not in self.cache:
            address = ipaddress.ip_address(ip)
            self.cache[ip] = next((place for network, place in self.networks if address in network), None)
        return self.cache[ip]


def in_networks(ip, networks):
    address = ipaddress.ip_address(ip)
    return any(address in ipaddress.ip_network(network) for network in networks)


def distance_km(a, b):
    """Shortest distance over the Earth's surface (the haversine formula)."""
    lat1, lon1, lat2, lon2 = map(math.radians, (a.latitude, a.longitude, b.latitude, b.longitude))
    h = (math.sin((lat2 - lat1) / 2) ** 2
         + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2)
    return 2 * 6371 * math.asin(math.sqrt(h))
