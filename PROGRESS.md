# Progress

- [x] 1. Log simulator and answer key
- [x] 2. Parsers
- [x] 3. Detection rules
- [x] 4. Alerts
- [x] 5. Scoring
- [x] 6. Dashboard
- [x] 7. Commands
- [x] GitHub Actions
- [x] STUDY.md
- [x] README with screenshots and scores
- [x] Fresh-clone check: tests pass, and the demo gives an identical dashboard on Python 3.11, 3.12 and 3.13

## Left for you

- [ ] Rule six, off-hours logins. Start in `nightshift/rules/off_hours_login.py`.
- [ ] Decide whether to add a license.

## Known gaps

- Stealthy attacks are nearly all missed (1% caught in the benchmark). A longer time window and per-account counting across addresses are the obvious next steps.
- About a quarter of alerts are false alarms.
- The dashboard was checked in Chromium at phone and computer sizes, but not on a real phone or in Safari.
