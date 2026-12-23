# Decisions

Choices made while building NightShift overnight, and why. Newest sections are at the bottom.

## Project setup

- **Repository.** This session started with no code. `tp009879/Night-shift-` was empty and had been pushed to a minute earlier, so I took it as the home for this project. Commits go straight to `main` because an empty repository has no other branch to compare with.
- **Python 3.11 or newer.** That is the first version with `tomllib`, which reads the config file without an extra package.
- **Run it from the clone.** `python -m nightshift demo` works with nothing installed. I did not build an installable package, because the config and location files are meant to be opened and edited.
- **MIT license**, chosen by the project owner. The copyright line uses the GitHub username. The dashboard fonts keep their own license, the SIL Open Font License.

## Simulator

- **The company** is Brackwater Logistics, a made-up freight firm in Liverpool. November there is on GMT, so log times in UTC match office clocks.
- **Every IP is a documentation address** (RFC 5737 and RFC 3849), including the office ones. A test checks this. That leaves only 768 IPv4 addresses, so the fake internet is small and scanner addresses repeat more than they would in real life.
- **The demo seed is 7**, picked before any scores existed. I did not shop around for a flattering one.
- **Attacks come in three styles**: loud, moderate and stealthy. Their timings come from ranges that describe attackers. I also fixed the detection thresholds before running a score. Some stealthy attacks should get through, and hiding that would defeat the point.
- **Decoys.** The simulator also creates innocent events that look bad, such as a forgotten password or a broken scheduled job. Without them the false-alarm numbers would be meaningless.
- **The simulator never reads `config.toml`**, and a test enforces it.
- **Two attacks for rule six.** Off-hours logins are in the logs and the answer key, but do not count in the score until you turn your rule on.
- **Answer key labels describe the attacker, not our thresholds.** Someone guessing 6 passwords is labelled brute force even though the rule needs 10. That costs us points, honestly.

## Parsers

- **One line, one row for CSV.** Normally a stray quote mark can swallow the rest of a CSV file. Reading each line by itself limits the damage to that line. The cost: a field containing a real line break is counted as bad.
- **Missing years.** Classic `auth.log` lines have no year, so NightShift borrows it from the newest dated line elsewhere in the logs. A lone date far from every other date is ignored, so one corrupt line cannot shift the rest. You can also force a year in `config.toml`.
- **"Ignored" and "bad" are separate counts.** Ignored means healthy but not about logins. Bad means broken.
- **"Invalid user" lines are not counted as failures**, because `sshd` also writes a "Failed password" line for the same attempt.
- **Usernames cannot forge an address.** Attackers choose the username, so one can contain `from 192.0.2.10 port 22`. The parser takes the last "from" on the line, which `sshd` wrote. The simulator includes this trick.
- **Limits against hostile input.** Lines over 64 KB are skipped, and "message repeated" counts stop at 1,000.

## Detection rules and alerts

- **Both parts landed in one commit**, because a rule has nothing to return without an alert.
- **Brute force and spraying are told apart by tries per account.** More than 3 on average is brute force; 3 or fewer over many accounts is spraying. One IP's burst can therefore only be one or the other at any moment.
- **Both group by a single IP address.** This is simple to explain and is how tools like fail2ban work. It also means an attacker who spreads guesses over many addresses gets through. I left that in, and the scorecard shows it.
- **One attack should make one alert.** A burst keeps growing until things go quiet for a full window.
- **"Success after failures" needs the success to come from the attacking IP.** Otherwise every attack on Bob would raise an alarm when the real Bob logs in at his desk.
- **Impossible travel ignores our own servers and VPN gateway**, because those addresses say where a machine is, not where the person is.
- **New Windows admins are matched by account ID (SID)**, since group events may show a display name instead of a login name.
- **Company addresses lower the severity but never hide an alert.** Insiders and infected laptops exist.
- **MITRE IDs were checked against attack.mitre.org** on 23 December 2026 (ATT&CK v20.1). The site now calls T1078's old "Defense Evasion" tactic "Stealth", so the code uses the current name.
- **Rule six is an exercise.** It has a stub, hints and skipped tests. No solution exists anywhere in the repository or its history.

## Scoring

- **The detector cannot see the answer key.** Four checks back this up: the key lives outside the logs folder, the detector code never imports the scorer, a test records every file Python opens during a scan, and another test shows that results do not change when the key is missing or full of lies.
- **I did not tune the thresholds.** They were set to common-sense values before the first score and never changed. The first score was the final score.
- **Alerts must match on address and time**, not just on the account. Otherwise a colleague's typo during an attack would count as a catch.
- **"Side alerts" are a separate column.** A break-in from Osaka also trips impossible travel. That is not a false alarm, but it should not earn a point either.
- **A benchmark over 100 simulated companies** (`scripts/benchmark.py`) sits next to the demo score, because a few attacks per rule is too small a sample. It uses seeds 1001 to 1100. I used seeds 1 to 50 while building.

## Dashboard

- **The look is a building at night.** Each row is one night, noon to noon, so midnight sits in the middle and one night's trouble stays together. Each hour is a window. This also fits a phone held upright.
- **No JavaScript at all.** The timeline links and severity filter are plain HTML and CSS. The page also tells the browser to refuse all scripts and all network requests, so an injected script would not run even if escaping had a hole.
- **Escaping is the default, not a step to remember.** Every tag is built by one function that escapes whatever it is given. Tests feed hostile text through every field and check that no tag appears or disappears.
- **Invisible characters are shown as codes**, in the HTML and in the terminal. They can hide text or mess up a terminal window.
- **Severity is shown by fill level as well as colour**, and by a word in the alert list, so it does not depend on colour vision.
- **Fonts.** Barlow and Barlow Condensed are packed into the page so it looks the same offline. They are free under the SIL Open Font License, included in `nightshift/dashboard/fonts/OFL.txt`. They are files, not a Python package.
- **Tapping a window jumps to the alert but does not open it.** Opening it as well would need JavaScript or newer browser features.

## Commands

- **The score command refuses mismatched files.** If you scan your own logs, or re-run the simulator without scanning again, it stops and says so instead of giving a wrong score. The report leaves out an outdated scorecard.

## Checking the tests

- **I broke the code on purpose** in 13 ways, in throwaway copies, to see whether the tests noticed. They caught 11. One survivor was harmless. The other was a real gap in the spraying tests, now covered.

## Exercise

- **I checked that rule six can be solved** with a throwaway version outside the repository, then deleted it. All three skipped tests can pass, and the scorecard picks the rule up on its own.
