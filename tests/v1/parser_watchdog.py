"""Measure parser growth by counted work in a child process.

The child counts the steps (calls, generator resumptions, loop iterations) of each
run with ``work_count.steps``; the counts depend on the code and its input, not on
the speed or load of the machine. Work inside one builtin operation is one step
whatever its length, so the child also counts the volume of that work where it can
see it: a list or tuple input (and the lists and tuples it holds directly) is
handed to a separate run as a ``work_count.track`` copy that counts every element
the parser takes from it by iteration, index, slice or copy. Copying the rest of
such a list for every item keeps the steps linear (104/404 for 50/200 items), but
its volume grows with the square (1 275/20 100 elements); both must stay linear.

Builtin work the child cannot see (one regular expression scan, a copy of a set or a
string) needs a large input: the caller chooses it explicitly with ``big`` (no
default, no guess from the step counts). With ``big`` the child runs an input ``big``
times larger than the larger measured one: linear work finishes in a small fraction
of the watchdog, quadratic work cannot finish before it. ``big=None`` is for a path
that caps its input or whose builtin work is bounded per counted step (e.g. one
short line per loop iteration); the caller says why.

Explicit fork preserves test closures and monkeypatches on Python 3.14, whose
multiprocessing default changed. A blocked regex cannot block the test runner; the
watchdog is a hard stop, not a speed budget.
"""
import gc
import multiprocessing
import traceback

from work_count import Volume, steps, track


def _linear(first, second, factor):
    # ``factor`` times the input: allow linear growth with a fixed reserve and reject
    # quadratic (factor squared) or exponential growth. The counts are exact, so no noise floor.
    return second <= first * factor * 1.5


def measured_growth(build, run, small=2500, *, big, factor=4, timeout=120):
    context = multiprocessing.get_context('fork')
    reader, writer = context.Pipe(duplex=False)

    def measure():
        reader.close()
        try:
            gc.disable()
            result = run(build(small))  # first use: imports and caches are not part of the work
            sizes = (small, small * factor)
            counts = [steps(run, build(size))[1] for size in sizes]
            volumes = []
            for size in sizes:
                volume = Volume()
                run(track(build(size), volume, depth=2))
                volumes.append(volume.elements)
            if big:
                run(build(small * factor * big))
            writer.send(('ok', result, counts, volumes))
        except BaseException:
            writer.send(('error', traceback.format_exc()))
        finally:
            writer.close()

    child = context.Process(target=measure)
    child.start()
    writer.close()
    try:
        if not reader.poll(timeout):
            raise AssertionError(f'parser subprocess exceeded {timeout}s watchdog')
        try:
            message = reader.recv()
        except EOFError as exc:
            raise AssertionError('parser subprocess exited without a result') from exc
        child.join(1)
        assert message[0] == 'ok', message[1]
        assert child.exitcode == 0, child.exitcode
        _, result, (first, second), (handed, handed_large) = message
        assert _linear(first, second, factor), ('steps', first, second)
        assert _linear(handed, handed_large, factor), ('elements', handed, handed_large)
        return result
    finally:
        if child.is_alive():
            child.kill()
        child.join()
        reader.close()
