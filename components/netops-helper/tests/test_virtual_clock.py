"""Origin invariance and actual parent/worker/pacing clock sharing."""
import multiprocessing

import pytest

from netops_helper import engine, endpoint_worker, locate
from support.virtual_clock import Clock, install, worker_source


def _worker(monkeypatch, parent_clock, code):
    # A separate process that starts from the unpatched modules (the parent's patches are undone first) and
    # installs the shared clock only through the worker bootstrap; forked, so no interpreter start and no import
    # (the bootstrap of new interpreters is exercised by test_locate_parallel_worker and review_replay_support).
    monkeypatch.undo()
    assert engine._now != parent_clock.monotonic and endpoint_worker.time.monotonic != parent_clock.monotonic
    exec(compile(code, '<worker>', 'exec'), {'__name__': '__worker__'})


@pytest.mark.parametrize('origin', [0.0, 10_000_000.0])
def test_parent_worker_budget_and_pacing_share_advances(tmp_path, monkeypatch, origin):
    clock = Clock(origin, tmp_path / 'clock')
    install(monkeypatch, clock)
    budget = locate.Budget()
    code = worker_source(clock) + '''
assert engine._now == clock.monotonic and endpoint_worker.time.monotonic == clock.monotonic
budget = locate.Budget()
assert budget.now() == engine._now() == endpoint_worker.time.monotonic()
engine._sleep(5)
assert budget.remaining() == locate.MAX_SECONDS - 5
'''
    worker = multiprocessing.get_context('fork').Process(target=_worker, args=(monkeypatch, clock, code))
    worker.start()
    worker.join(timeout=10)
    if worker.is_alive():
        worker.kill()
        worker.join()
        pytest.fail('the worker did not finish within 10 s')
    assert worker.exitcode == 0
    assert engine._now() == endpoint_worker.time.monotonic() == origin + 5
    assert budget.remaining() == locate.MAX_SECONDS - 5
    engine._sleep(2)
    assert clock() == origin + 7


def test_existing_clock_is_not_reset(tmp_path):
    path = tmp_path / 'clock'
    first = Clock(7.0, path)
    first.advance(3.0)
    assert Clock(99.0, path).monotonic() == 10.0
    assert not list(tmp_path.glob('.clock-*'))
