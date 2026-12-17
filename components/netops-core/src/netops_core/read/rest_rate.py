"""One rolling REST request window per target across the role and plugin transports."""
from collections import deque
from threading import Lock

_lock = Lock()
rates = {}


def admit(key, policy, now):
    with _lock:
        for old in list(rates):
            if not rates[old] or now - rates[old][-1] >= 3600:
                del rates[old]
        times = rates.setdefault(key, deque())
        while times and now - times[0] >= policy["window_seconds"]:
            times.popleft()
        if len(times) >= policy["requests"]:
            return False
        times.append(now)
        return True
