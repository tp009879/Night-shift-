"""Tools several rules share: grouping events, and a sliding time window."""

from collections import Counter, defaultdict, deque


def group_by(events, key):
    groups = defaultdict(list)
    for event in events:
        groups[key(event)].append(event)
    return groups


class SlidingWindow:
    """Remembers only the last few minutes of events.

    Add events in time order and old ones fall off the back. It keeps a running
    count per account, so checking it is quick even during a huge attack.
    """

    def __init__(self, length):
        self.length = length
        self.events = deque()
        self.tries_per_account = Counter()

    def add(self, event):
        self.forget_before(event.time - self.length)
        self.events.append(event)
        self.tries_per_account[event.user] += 1

    def forget_before(self, time):
        while self.events and self.events[0].time < time:
            old = self.events.popleft()
            self.tries_per_account[old.user] -= 1
            if not self.tries_per_account[old.user]:
                del self.tries_per_account[old.user]

    @property
    def total(self):
        return len(self.events)

    @property
    def accounts(self):
        return len(self.tries_per_account)


def find_bursts(events, length, looks_bad):
    """Find stretches of events that trip `looks_bad(window)`.

    Once tripped, the burst keeps growing until things go quiet for a whole
    window. That way one attack makes one alert instead of hundreds.
    """
    bursts = []
    window, burst = SlidingWindow(length), None
    for event in events:
        if burst and event.time - burst[-1].time <= length:
            burst.append(event)
            continue
        burst = None
        window.add(event)
        if looks_bad(window):
            burst = list(window.events)
            bursts.append(burst)
            window = SlidingWindow(length)
    return bursts
