"""Deterministic work limits for complexity tests (no wall-clock budgets).

A copy of components/netops-helper/tests/support/work_count.py for the installed unit tests.

``profile`` counts the steps an interpreter takes while a callable runs: every
call (Python or builtin), every generator resumption and every loop iteration
(a jump back in the control flow), using ``sys.monitoring`` with a tool id of its
own. The count depends only on the code and its input, not on the speed or load
of the machine, the scheduler or a coverage tool (which uses another tool id).
A test compares the steps of a larger input with those of a smaller one
(``growth``): linear work grows with the input, quadratic work with its square.

One builtin operation (one regular expression scan, one string copy) is one step
whatever its length. A test of a single regular expression therefore uses an
input large enough that quadratic work cannot finish within a generous hard stop
(``hard_stop``), while linear work needs a small fraction of it.

Work inside builtin operations that copy or rescan a sequence (``items[i:]``,
``list(items)``, ``items.copy()``) is one step per operation whatever its length, so a
copy of the remaining list per item keeps the step count linear while the copied
elements grow quadratically. ``track`` wraps a list or tuple of the tested path so
that every element it hands out (iteration, index, slice, copy, concatenation) is
counted in a ``Volume``; a test bounds that volume as it bounds the steps.

``watch`` in ``profile`` counts the calls (Python or builtin) whose first argument
is one of the watched objects, e.g. every preparation of a known secret.
"""

from __future__ import annotations

import collections
import contextlib
import signal
import sys
import threading

_MONITORING = sys.monitoring
_EVENTS = _MONITORING.events
# Tool ids 3 and 4 are not assigned to debuggers, coverage, profilers or optimizers.
_TOOLS = (3, 4)


class Work:
    """The steps counted while one callable ran."""

    def __init__(self, steps, starts, watched=0):
        self.steps = steps
        self._starts = starts
        self.watched = watched  # calls whose first argument was a watched object

    def of(self, function):
        """Calls of one Python function (matched by its code object, not by its name)."""
        return self._starts.get(getattr(function, "__code__", None), 0)


def profile(function, *args, watch=(), **kwargs):
    """Return ``(result, Work)`` of ``function(*args, **kwargs)`` in this thread.

    ``watch``: objects (by identity) whose use as the first argument of a call is counted
    in ``Work.watched``; for a method call that is the object the method belongs to.
    """
    tool = next((tool for tool in _TOOLS if _MONITORING.get_tool(tool) is None), None)
    if tool is None:
        raise RuntimeError("no free sys.monitoring tool id for the work count")
    owner = threading.get_ident()
    starts = collections.Counter()
    watched_ids = frozenset(map(id, watch))
    kept = tuple(watch)  # the watched objects stay alive, so their ids stay theirs
    steps = watched = 0

    def step(*_):
        nonlocal steps
        if threading.get_ident() == owner:
            steps += 1

    def call(_code, _offset, _callable, first):
        nonlocal steps, watched
        if threading.get_ident() == owner:
            steps += 1
            if id(first) in watched_ids:
                watched += 1

    def start(code, _offset):
        nonlocal steps
        if threading.get_ident() == owner:
            steps += 1
            starts[code] += 1

    _MONITORING.use_tool_id(tool, "netops-work-count")
    try:
        _MONITORING.register_callback(tool, _EVENTS.PY_START, start)
        for event in (_EVENTS.PY_RESUME, _EVENTS.JUMP):
            _MONITORING.register_callback(tool, event, step)
        _MONITORING.register_callback(tool, _EVENTS.CALL, call)
        _MONITORING.set_events(tool, _EVENTS.PY_START | _EVENTS.PY_RESUME | _EVENTS.CALL | _EVENTS.JUMP)
        try:
            result = function(*args, **kwargs)
        finally:
            _MONITORING.set_events(tool, _EVENTS.NO_EVENTS)
    finally:
        for event in (_EVENTS.PY_START, _EVENTS.PY_RESUME, _EVENTS.CALL, _EVENTS.JUMP):
            _MONITORING.register_callback(tool, event, None)
        _MONITORING.free_tool_id(tool)
    del kept
    return result, Work(steps, dict(starts), watched)


def steps(function, *args, **kwargs):
    """Return ``(result, number of steps)`` of ``function(*args, **kwargs)``."""
    result, work = profile(function, *args, **kwargs)
    return result, work.steps


def growth(function, small, large):
    """``(ratio, small steps, large steps)`` of ``function`` on two inputs."""
    function(small)  # first use: imports and caches are not part of the work
    _, before = steps(function, small)
    _, after = steps(function, large)
    return after / before, before, after


class Volume:
    """Elements handed out by the tracked sequences of one run."""

    def __init__(self):
        self.elements = 0


def _counted(iterator, volume):
    for item in iterator:
        volume.elements += 1
        yield item


class _Tracked:
    """Counts every element a list or tuple hands out: iteration (as far as it goes),
    index, slice, copy, concatenation, repetition, search."""

    def __getitem__(self, key):
        item = self._base.__getitem__(self, key)
        self.volume.elements += len(item) if isinstance(key, slice) else 1
        return item

    def __iter__(self):
        return _counted(self._base.__iter__(self), self.volume)

    def __reversed__(self):
        base = self._base
        return _counted((base.__getitem__(self, index) for index in range(len(self) - 1, -1, -1)), self.volume)

    def __contains__(self, item):
        self.volume.elements += len(self)
        return self._base.__contains__(self, item)

    def __add__(self, other):
        self.volume.elements += len(self) + len(other)
        return self._base.__add__(self, other)

    def __radd__(self, other):
        self.volume.elements += len(self) + len(other)
        return other + self._base.__getitem__(self, slice(None))

    def __mul__(self, count):
        self.volume.elements += len(self) * max(count, 0)
        return self._base.__mul__(self, count)

    __rmul__ = __mul__

    def index(self, *args):
        self.volume.elements += len(self)
        return self._base.index(self, *args)

    def count(self, item):
        self.volume.elements += len(self)
        return self._base.count(self, item)


class TrackedList(_Tracked, list):
    _base = list

    def copy(self):
        self.volume.elements += len(self)
        return list.copy(self)


class TrackedTuple(_Tracked, tuple):
    _base = tuple


def track(value, volume, depth=1):
    """``value`` with its lists and tuples (``depth`` levels) counting into ``volume``.

    Only exact lists and tuples are wrapped; strings, named tuples and other types stay.
    """
    if depth <= 0 or type(value) not in (list, tuple):
        return value
    items = [track(item, volume, depth - 1) for item in value]
    wrapped = TrackedList(items) if type(value) is list else TrackedTuple(items)
    wrapped.volume = volume
    return wrapped


@contextlib.contextmanager
def hard_stop(label, seconds=600):
    """Fail a hung call after ``seconds``: a stop against hangs, not a speed budget.

    The counted checks decide; the default leaves a reserve of far more than ten times any
    linear run of these tests, also with a quarter of a CPU on a shared runner.
    """
    def expired(*_):
        raise AssertionError(f"{label} exceeded the {seconds} s hard stop")
    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
