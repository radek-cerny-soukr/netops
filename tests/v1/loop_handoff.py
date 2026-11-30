"""Deterministic checks that long work leaves the event loop (or the main thread) free.

No gap of the loop is measured. Instead:

- ``answered`` is called by the worker in the middle of its work: it asks the event loop
  to answer and waits for the answer. The loop answers only while it runs, so an answer
  proves that the work was handed off and the loop kept running during it. Work that runs
  on the loop thread itself is refused at once (the answer could never come). The wait
  is a generous timeout against a hang, not a speed budget.
- ``Windows`` stands in for a compiled expression and records the window (start, end)
  of every ``search``: a scan split into bounded windows holds the interpreter lock for
  one window at a time, so a test checks the number and the largest size of the windows.
"""
import sys
import threading

WAIT = 600  # seconds; a stop against a hung worker, not a speed budget


def answered(loop, loop_thread, timeout=WAIT):
    """True when ``loop`` (running in ``loop_thread``) answers while this worker waits."""
    if threading.get_ident() == loop_thread:
        return False
    answer = threading.Event()
    loop.call_soon_threadsafe(answer.set)
    return answer.wait(timeout)


class Windows:
    """A compiled expression that records the window of every ``search``.

    ``during(count)`` runs before the ``count``-th search, e.g. to let the loop answer
    in the middle of the scan.
    """

    def __init__(self, pattern, during=None):
        self.pattern, self.during, self.windows = pattern, during, []

    def search(self, string, pos=0, endpos=sys.maxsize):
        end = min(max(endpos, 0), len(string))
        self.windows.append((min(max(pos, 0), end), end))
        if self.during is not None:
            self.during(len(self.windows))
        return self.pattern.search(string, pos, endpos)

    def __getattr__(self, name):
        return getattr(self.pattern, name)

    def check(self, test, length, step, overlap, passes=1):
        """``passes`` scans, each covering ``length`` characters in order in windows ``step`` apart
        and at most ``step + overlap`` long."""
        expected = -(-length // step)
        test.assertEqual(len(self.windows), passes * expected, "one bounded window per step of the text")
        test.assertEqual([start for start, _ in self.windows], [index * step for index in range(expected)] * passes)
        test.assertLessEqual(max(end - start for start, end in self.windows), step + overlap)
        test.assertEqual([end for _, end in self.windows[expected - 1::expected]], [length] * passes)
