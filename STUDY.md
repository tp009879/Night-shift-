# Study guide

This explains how NightShift works in simple words, then gives you 15 interview questions to practise. Read it with the code open.

## The big picture

```
simulator  ->  log files  ->  parsers  ->  events  ->  rules  ->  alerts  ->  dashboard
     |                                                              |            ^
     +------------->  answer key  ------------------------->  scoring  ---------+
```

The answer key only ever goes to the scoring step. The detector never sees it. If it could, the scores would mean nothing.

A good order to read the code:

1. `nightshift/event.py`, because everything else uses it
2. `nightshift/rules/brute_force.py` with `nightshift/rules/common.py`
3. `nightshift/parsers/linux.py`
4. `nightshift/engine.py`
5. `nightshift/scoring.py`

## How each part works

### 1. The simulator

It invents a freight company with 34 staff and plays out two weeks: people sign in, mistype, travel and work nights. Then it hides attacks among them.

- **The seed** controls the randomness. The same seed always gives exactly the same files, so you can repeat a result or a bug.
- **Attack styles** are loud, moderate and stealthy. A loud attacker guesses every few seconds. A stealthy one waits minutes or uses many addresses.
- **Decoys** are innocent events that look bad, such as someone forgetting a password. Without decoys, false alarms could not be measured.
- **The answer key** records every attack: when, which address, which accounts, and which rule should notice.

### 2. The parsers

Linux and Windows describe the same thing very differently. A parser turns both into one `Event`: time, kind, host, user, address, and the original line. The rules then need to be written only once.

- **Broken lines** raise a `BadLine` error. The reader catches it, counts the line and carries on.
- **Regular expressions** are patterns that pull pieces out of text. Look at `FAILED` in `linux.py`.
- **Missing years.** Older Linux logs write `Nov 4 08:15:01` with no year, so the parser borrows the year from other lines.
- **Log injection.** An attacker can type `admin from 192.0.2.10 port 22 ssh2` as a username to frame another address. The pattern takes the last "from" on the line, because `sshd` wrote that one itself.

### 3. The rules

Most rules use a **sliding window**: they keep only the last few minutes of events and look at those. When a new event arrives, old ones drop off.

| Rule | In one sentence |
| --- | --- |
| Brute force | 10 or more failures from one address in 10 minutes, averaging more than 3 per account |
| Password spraying | 8 or more accounts failed from one address in 30 minutes, averaging 3 tries or fewer each |
| Success after many failures | A login works after 5 failures on that account, or 10 on any accounts, from the same address in 30 minutes |
| Impossible travel | Two logins at least 500 km apart that would need more than 900 km/h |
| New account given admin | An account joins an admin group within 60 minutes of being created |

All of those numbers live in `config.toml`. Lower them and you catch more attacks but raise more false alarms. Raise them and the opposite happens. That trade-off is the heart of detection work.

### 4. The alerts

An alert should let a tired person at 3 am decide what to do. So each one says what happened, why it matters, what to do next, and shows the exact log lines.

**MITRE ATT&CK** is a public list of attacker techniques with ID numbers. Using the IDs lets different tools and teams talk about the same thing.

### 5. Scoring

An alert counts as a catch if it came from the right rule, at the right time, about the same address.

- **Caught**: the right rule noticed the attack.
- **Missed**: it did not. Also called a false negative.
- **False alarm**: the alert was about something innocent. Also called a false positive.
- **Side alert**: a different rule noticed a real attack. It is neither a catch nor a false alarm.

Two standard words to know:

- **Recall** is the share of attacks you caught. The benchmark says 66%.
- **Precision** is the share of alerts that were real. The benchmark says 76%, counting side alerts as real because they do point at a real attack.

### 6. The dashboard

It is one HTML file with everything inside, so it works offline.

- **Escaping** turns `<` into `&lt;`, so the browser shows it as text instead of running it. The `element()` function in `safe_text.py` does this to everything by default.
- **Content Security Policy** is a line in the page telling the browser what to allow. This page allows its own styles and fonts, and no scripts.
- Using both is called **defence in depth**. If one layer fails, the other still protects you.

### 7. The tests

Each rule has tests for attacks it must catch and normal activity it must ignore. Some other tests worth reading:

- `test_isolation.py` watches every file Python opens during a scan, to show the answer key is never read.
- `test_dashboard.py` pretends an attacker controls every word on the page.
- `test_parsers.py` feeds in thousands of random bytes to make sure nothing crashes.

GitHub Actions runs all of them on Linux, Windows and macOS after every push.

## Try these yourself

1. Change `failures` for brute force from 10 to 5, then run `scan` and `score`. What did you gain, and what did it cost?
2. Run the demo with three different seeds. How much do the scores jump around? This is why the benchmark uses 100.
3. Open the dashboard and find the alert whose usernames contain code. Then find where `safe_text.py` made it harmless.
4. Pick one missed attack from the scorecard and find its lines in the logs. How would you catch it?
5. Write rule six. Start with the hints in `nightshift/rules/off_hours_login.py`.

## 15 interview questions

**1. What does NightShift do?**
It reads Linux and Windows login logs, looks for five kinds of attack, and writes a plain-English alert for each one with evidence and a next step. It also scores itself on simulated attacks, so I can say how well it works.

**2. What is the difference between brute force and password spraying?**
Brute force is many passwords against a few accounts. Spraying is one or two common passwords against many accounts. Spraying avoids lockouts because each account sees only a couple of failures. So you have to group failures by where they come from, not by account.

**3. Why does a successful login after failures matter more than the failures?**
Failed guesses happen all day on any public server. A success after them suggests the attacker is now inside. That changes the job from watching to responding, so from an outside address NightShift marks it critical.

**4. How does impossible travel work, and when is it wrong?**
It takes two logins in a row by one person, works out the distance between the two locations, and divides by the time. If the speed beats a passenger jet, it raises an alert. VPNs fool it, because they make you appear to be somewhere else. IP location data is also imprecise, so it ignores anything under 500 km.

**5. What are precision and recall? Which matters more?**
Precision is how many of your alerts were real. Recall is how many of the attacks you caught. It depends on the cost of each mistake. Missing a break-in is expensive, but too many false alarms teach people to ignore alerts. In my benchmark recall was 66% and precision was 76%.

**6. Your tool misses almost every stealthy attack. Why, and what would you do?**
The rules count events in short windows from a single address. An attacker who waits ten minutes between guesses, or uses many addresses, stays under the limit. I would add a longer window with its own threshold, and count failures per account across all addresses. Both would raise more false alarms, so I would measure them with the benchmark first.

**7. How did you choose the thresholds?**
They are common-sense starting points: people mistype a few times, not ten times in ten minutes. They were set before the first score and not tuned afterwards, because tuning against the same test you report makes the score look better than it is. In a real company I would tune them on that company's own normal activity.

**8. How do you know the detector is not cheating?**
The answer key is in a separate folder and only the scoring code opens it. One test records every file opened during a scan. Another shows that the alerts stay the same when the key is missing or full of lies.

**9. Why treat log text as untrusted?**
Attackers write part of it. The username field holds whatever they typed. They could put a script in it to attack whoever opens the report, or fake text to frame another address. So NightShift escapes everything it shows and reads the address from the part of the line that the server wrote.

**10. What is cross-site scripting, and how did you prevent it?**
It is when an attacker's text gets run as code in someone else's browser. I escape every piece of text by default, the page has no JavaScript, and a Content Security Policy tells the browser to refuse scripts. Tests push hostile text through every field.

**11. What do Windows events 4624, 4625, 4720 and 4728 mean?**
4624 is a successful login. 4625 is a failed one. 4720 means an account was created. 4728 means someone was added to a global group in the domain, such as Domain Admins. 4732 is the version for a local group.

**12. What is MITRE ATT&CK, and how did you use it?**
It is a public catalogue of what attackers do, organised by goal and technique. Each alert carries an ID, such as T1110.003 for password spraying. The IDs were checked on the official site, which had renamed one tactic since many guides were written.

**13. An alert says a new account became a Domain Admin after four minutes. What do you do?**
First I would look for a ticket or a person who can explain it, because IT does this legitimately. If nobody can, I would disable the new account, then look at the account that created it, since that one may be stolen. I would check what both did, look for other new accounts, and write down each step with times.

**14. How would this change for a large company?**
It loads everything into memory, which will not work for billions of events. I would process events as a stream, keep the recent window in a shared store, and send alerts to the company's existing alert system. I would also group related alerts into one incident. In practice a SIEM such as Splunk or Microsoft Sentinel does much of this.

**15. You built this with Claude Code. What is yours?**
Answer this one honestly and in your own words. A strong answer covers what you asked for and why, what you checked, what you changed, and what you learned. Rule six is the best evidence, so write it yourself and be ready to explain every line. If an interviewer asks about code you do not understand, say so, then go and learn it.
