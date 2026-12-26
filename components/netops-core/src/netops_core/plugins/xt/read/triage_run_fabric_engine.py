"""The steps of the Helper diagnostics that only Fabric Engine has, and the one session that they read in.

The Helper asks for a step by its name at a fixed point and hands over what the step needs of the role: `engine` (its
names are read at each use) and the health rules `triage`. A new diagnostic adds its platforms to DIAGNOSTICS, a step
of its name and its text in `_TRIAGE_VANTAGE` of the role; it reads through `session_reads`."""

from __future__ import annotations

from . import page_fabric_engine, triage_health_fabric_engine, triage_port_fabric_engine, triage_routing_fabric_engine

PLATFORMS = frozenset({"fabric_engine"})
# A diagnostic that is not listed is refused by the role before any read.
DIAGNOSTICS = {"triage_health": PLATFORMS, "triage_port": PLATFORMS, "triage_routing": PLATFORMS}


def vantage_name(platform, tool):
    return tool + "_fabric_engine"


def session_reads(engine, auth, tool, reads):
    """Read the catalogue queries `reads`, pairs (query, parameters), in one session; returns `read(query)`.

    `read` gives the answers of `page_fabric_engine.fabric_engine_session`, also for "version" (with `identity` and
    `firmware_support`), "software" and "account". A query outside the target policy is not sent and answers
    `permission_denied`; without "version" nothing is sent."""
    denied = {"ok": False, "reason": "permission_denied"}
    steps = engine.progress.Steps(tool, total=len(reads) + 2)
    answers, allowed = {}, []
    for query, parameters in (("version", {}), *reads):
        try:
            _, command, _ = engine._ssh_read_state(auth, "fabric_engine", query, parameters)
        except engine.PolicyScopeError:
            answers[query] = denied
        else:
            allowed.append((query, command, parameters))
    if "version" in answers:
        return lambda query: denied
    found, envelope = page_fabric_engine.fabric_engine_session(engine, auth, allowed[1:], done=steps.read)
    for query, answer in found.items():
        if answer.get("text"):
            engine.derived_visibility.record("fabric_engine", query, answer["text"])
    # The model is only a part of the word that the switch prints, so the strict view needs the parsed identity as well.
    engine.derived_visibility.record_values("fabric_engine", "version", envelope.get("identity"))
    if found["version"]["ok"]:
        found["version"].update(identity=envelope.get("identity"),
                                firmware_support={"firmware_support": envelope["firmware_support"]}
                                if envelope.get("firmware_support") else {})
    answers.update(found)
    return answers.__getitem__


def triage_health(engine, auth, triage, clock):
    def run(checked):
        return triage_health_fabric_engine.run(checked, clock, normalization=engine.normalization)

    read = session_reads(engine, auth, "triage_health", [
        (query, {}) for query in triage_health_fabric_engine.FABRIC_ENGINE_HEALTH_QUERIES])
    return engine._run_triage(auth, run, read, "triage_health", identity_query="version")


def triage_port(engine, auth, triage, interface, domain):
    if domain != "s0":
        raise ValueError("domain applies only to Switch Engine triage_port")
    reads = [(query, {"interface": interface} if scoped else {}) for _, query, scoped in triage_port_fabric_engine.READS]
    # Refuse a malformed or foreign port before the session, also when some of the port queries are not enabled.
    query = next((query for query, parameters in reads if parameters and query in auth.enabled_queries), "port_errors")
    engine._ssh_read_state(auth, "fabric_engine", query, {"interface": interface})
    read = session_reads(engine, auth, "triage_port", reads)
    return engine._run_triage(auth, lambda checked: triage_port_fabric_engine.run(interface, checked), read,
                              "triage_port", identity_query="version")


def triage_routing(engine, auth, triage, clock, address):
    def run(checked):
        return triage_routing_fabric_engine.run(address, checked, clock, normalization=engine.normalization)

    read = session_reads(engine, auth, "triage_routing", [
        (query, {}) for query in triage_routing_fabric_engine.READS.values()])
    result = engine._run_triage(auth, run, read, "triage_routing", identity_query="version")
    # The table prints a mask, the result a prefix length.
    engine.derived_visibility.record_values("fabric_engine", "route_table", result.get("chain"))
    return result
