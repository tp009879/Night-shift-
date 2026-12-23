"""Loads config.toml."""

import tomllib
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = PROJECT_ROOT / "config.toml"
DEFAULT_LOCATIONS = PROJECT_ROOT / "data" / "ip_locations.csv"


class ConfigError(Exception):
    """Something is wrong with config.toml. The message says what."""


class Settings(dict):
    """A dictionary that explains itself when a setting is missing."""

    def __init__(self, name, values):
        super().__init__(values)
        self.name = name

    def __missing__(self, key):
        raise ConfigError(f"config.toml has no '{key}' under [{self.name}]")


def load_config(path=DEFAULT_CONFIG):
    try:
        with open(path, "rb") as handle:
            return Settings("top level", tomllib.load(handle))
    except FileNotFoundError as error:
        raise ConfigError(f"no config file at {path}") from error
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        raise ConfigError(f"{path} is not valid TOML: {error}") from error


def rule_settings(config, rule_id):
    """One rule's settings, plus the company's own networks, which any rule may use."""
    values = config["rules"].get(rule_id, {"enabled": False})
    return Settings(f"rules.{rule_id}", {"company_networks": config["company"]["networks"], **values})
