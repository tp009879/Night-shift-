"""Rule 6: off-hours logins. THIS ONE IS YOURS TO WRITE.

The idea: a login at 3 in the morning by someone who works 9 to 5 is worth a
look, even if the password was right first time. No other rule catches that.

How to work on it
    1. Read impossible_travel.py first. Its shape is the closest to what you need.
    2. In config.toml, set enabled = true under [rules.off_hours_login] and add
       any settings your rule needs.
    3. Remove the skip line in tests/test_rule_off_hours_login.py.
    4. Run:  python -m pytest tests/test_rule_off_hours_login.py
    5. Run:  python -m nightshift demo   and look at your line in the scorecard.

Hints, from gentle to stronger. Stop reading when you have enough.

    Hint 1  Which one of the four event kinds matters here? See nightshift/event.py.

    Hint 2  event.time is a normal Python datetime in UTC. The company is in
            Liverpool and the logs are from November, so that is also local time.
            What would you do for an office in another country?

    Hint 3  "Off hours" crosses midnight. A test that works for 9 to 17 may not
            work for 22 to 6. Try a few times on paper before you code it.

    Hint 4  Are Saturday and Sunday office hours?

    Hint 5  Your first version will probably raise lots of false alarms. Look at
            which accounts they are. The company has a night shift, on-call
            engineers, and robots. How could the logs themselves tell you that a
            person normally works nights?

    Hint 6  Someone who logs in four times in one night should make one alert.

    Hint 7  For the MITRE ID, ask what the attacker is using to get in. Look at
            the choices in nightshift/mitre.py and read their pages.

There is no perfect answer. Being able to explain which false alarms you
accepted, and why, is the useful part.
"""

ID = "off_hours_login"
TITLE = "Off-hours login"


def detect(events, settings, locations):
    raise NotImplementedError("Rule six is waiting for you. See nightshift/rules/off_hours_login.py")
