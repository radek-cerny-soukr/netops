"""The steps of the Helper diagnostics that only Switch Engine (EXOS) has.

The Helper asks for a step by its name at a fixed point and hands over what the step needs of the role: `engine` (its
names are read at each use), the state `p` of one read and the health rules `triage`."""

from __future__ import annotations

from contextlib import ExitStack

from netops_core import ssh

from . import triage_health_exos, triage_routing_exos
from .page_exos import _EXOS_BLANK_STATUS_250_QUERIES
from .table_read_extreme import bind_planned_login

PLATFORMS = frozenset({"exos"})
# triage_health and triage_port run the common course of the role inside `one_login`; there is no step of these names.
DIAGNOSTICS = {"triage_health": PLATFORMS, "triage_port": PLATFORMS, "triage_routing": PLATFORMS}
CLASSIFIED_OUTPUT = True


def vantage_name(platform, tool):
    if tool in ("triage_health", "triage_routing"):
        tool += "_exos"
    return tool


def accepted_exit(engine, p):
    # Without a neighbor `show ospf neighbor` answers with a blank line and exit status 250.
    if p.query in _EXOS_BLANK_STATUS_250_QUERIES and p.rc == 250 and not p.cleaned.strip():
        return True
    return engine.normalization.exos_exit_250(p.normalized, p.rc, p.cleaned, p.command)


def health_profile(auth, triage, clock):
    """The number of planned reads and the run of the health check."""
    return len(triage.EXOS_HEALTH_QUERIES), lambda read: triage.run_exos(read, clock)


def _bind_login(engine, auth, stack):
    """One login with one address and one host key, which is verified before the first command.

    A key that expires in the cache meanwhile is not scanned again: the scan would wait for the lane that this login
    holds. The next diagnostic scans it."""
    bind_planned_login(engine, auth, stack)
    stack.callback(engine._bind_read_context(engine._OVERVIEW_ENDPOINT, {}))


def one_login(engine, auth, stack):
    """Bind the reads that follow to one login that asks for the identity once.

    Every read still checks the identity and completes the firmware warning, from the one reply of `show version` and
    of `show switch`. After a failed connection, a host key that was not verified or a timeout every other read fails
    the same way and sends nothing."""
    _bind_login(engine, auth, stack)
    catalogue = engine.READ_QUERIES["exos"]
    once = {catalogue[query].command for query in ("version", "switch")}
    replies, lost = {}, []

    def read(auth, platform, command, **options):
        if lost:
            raise lost[0]
        if command in replies:
            return replies[command]
        try:
            reply = engine._exec_read(auth, platform, command, **options)
        except ssh.OutputLimitError:
            raise  # One answer was too long; the login still works.
        except (*engine._TRANSPORT_EXCEPTIONS, engine.AuthenticationContextError) as failure:
            lost.append(failure)
            raise
        if command in once:
            replies[command] = reply
        return reply

    engine._PLANNED_EXOS_EXEC.get()["read"] = read


def triage_routing(engine, auth, triage, clock, address):
    """All queries over one login. After a failed connection or a timeout the remaining queries are not sent."""
    steps = engine.progress.Steps("triage_routing", total=len(triage_routing_exos.READS) + 1)
    lost = {}

    def read(query):
        if lost:
            return lost
        try:
            answer = engine.triage_health_read(auth, "exos", query)
        except engine.PolicyScopeError:
            return {"ok": False, "reason": "permission_denied"}
        finally:
            steps.read(query)
        if answer.get("reason") in ("timeout", "transport_error") or answer.get("error_code") == "ssh_unavailable":
            lost.update(answer)
        return answer

    def run(checked):
        return triage_routing_exos.run(
            address, checked, clock, normalization=engine.normalization, tables=engine.plugin_host.host().tables,
            builds=triage_health_exos.EXOS_HEALTH_TESTED)

    with ExitStack() as stack:
        _bind_login(engine, auth, stack)
        result = engine._run_triage(auth, run, read, "triage_routing", identity_query="version")
    # The table prints an address, a prefix length and a name in other forms than the result.
    engine.derived_visibility.record_values("exos", "route_table", result.get("chain"))
    return result
