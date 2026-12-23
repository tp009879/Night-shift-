# Decisions

Choices made while building NightShift overnight, and why. Newest sections are at the bottom.

## Project setup

- **Repository.** This session started with no code. `tp009879/Night-shift-` was empty and had been pushed to a minute earlier, so I took it as the home for this project. Commits go straight to `main` because an empty repository has no other branch to compare with.
- **Python 3.11 or newer.** That is the first version with `tomllib`, which reads the config file without an extra package.
- **Run it from the clone.** `python -m nightshift demo` works with nothing installed. I did not build an installable package, because the config and location files are meant to be opened and edited.
- **No license file.** That is a legal choice only you can make. Without one, others may read the code but not reuse it. MIT is the usual pick for a portfolio.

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
