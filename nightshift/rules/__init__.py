"""The detection rules, one file each.

Every rule file has:
    ID      its name in config.toml and in the scorecard
    TITLE   its name for people
    detect(events, settings, locations)
            gets every event in time order and yields Alert objects

To add a rule, write the file and add it to ALL_RULES.
"""

from . import (brute_force, impossible_travel, new_admin, off_hours_login,
               password_spraying, success_after_failures)

ALL_RULES = [brute_force, password_spraying, success_after_failures,
             impossible_travel, new_admin, off_hours_login]
