"""The catalogue queries of the Fabric Engine health and port checks: read-only, without parameters, and read through
the proxy and engine under a read-only account on the recorded replies of four switches (see TRIAGE)."""

import pytest

from netops_core.plugins.xt.identity import fabric_engine, fabric_engine_ssh
from netops_helper import engine, plugin_host, read_policy
from test_fabric_engine_public import CATALOG, PLATFORM, TRIAGE, Wire, public  # noqa: F401

COMMANDS = {
    "khi_performance_cpu": "show khi performance cpu",
    "khi_performance_memory": "show khi performance memory",
    "khi_resource_scaling": "show khi resource-scaling",
    "sys_info_power": "show sys-info power",
    "sys_info_fan": "show sys-info fan",
    "port_errors_all": "show interfaces gigabitethernet error",
    "poe_main": "show poe-main-status",
    "poe_power_measurement": "show poe-power-measurement",
}
# Queries of the checks that the catalogue already had.
OLDER = ("temperature", "poe_port")
READS = [(node, query) for node, captures in TRIAGE.items() for query in (*COMMANDS, *OLDER) if query in captures]
POE = ("poe_port", "poe_main", "poe_power_measurement")


def health():
    return plugin_host.xt_layer("read.fabric_engine_health_tables")


def reads():
    return plugin_host.xt_layer("read.fabric_engine_reads")


def ports(node, query):
    """The port list that verifies the error counters of all ports."""
    if query != "port_errors_all":
        return None
    rows, _, coverage = plugin_host.xt_layer("read.fabric_engine_tables").parse(
        "port_state", TRIAGE[node]["port_state"]["text"], {}, normalize_mac=str)
    assert rows and coverage["complete"]
    return [row["name"] for row in rows]


def answer(text, rc=0, complete=True, refusal=None):
    return fabric_engine_ssh.Result(rc, text.encode(), "", "t0", "t1", complete=complete, refusal=refusal)


def ssh_read(public, monkeypatch, query, reply):
    auth = public("ssh_read", queries=[query], platform=PLATFORM, query=query)
    wire = Wire(output={CATALOG.QUERIES[query].command: reply})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    return engine.ssh_read(auth, PLATFORM, query, {}, 0, 48_000, None), wire


@pytest.mark.parametrize("query", COMMANDS)
def test_a_query_is_a_reviewed_read_without_parameters(query):
    entry = CATALOG.QUERIES[query]
    assert not entry.slots and not entry.optional_slots and query not in CATALOG.PRIVILEGED_QUERIES
    assert read_policy.render_read_query(PLATFORM, query, {}, {}) == (PLATFORM, COMMANDS[query])
    read_policy._validate_query_command(PLATFORM, COMMANDS[query])
    # The reviewed set is exact: neither a longer command nor a write passes.
    for changed in (COMMANDS[query] + " 1/1", COMMANDS[query] + " | no-more",
                    COMMANDS[query].replace("show", "clear", 1), COMMANDS[query].replace("show", "no", 1)):
        with pytest.raises(RuntimeError, match="reviewed ACLI templates"):
            read_policy._validate_query_command(PLATFORM, changed)
    with pytest.raises(ValueError):
        read_policy.render_read_query(PLATFORM, query, {"interface": "1/1"}, {"interfaces": ("1/1",)})


@pytest.mark.parametrize("query", COMMANDS)
def test_the_proxy_refuses_a_foreign_parameter_before_any_session(public, monkeypatch, query):
    monkeypatch.setattr(fabric_engine_ssh, "open_session", lambda *_a, **_kw: pytest.fail("unexpected SSH"))
    for parameters in ({"interface": "1/1"}, {"vrf": "MgmtRouter"}, {"command": "reset"}):
        refused = public("ssh_read", queries=[query], platform=PLATFORM, query=query, parameters=parameters)
        assert isinstance(refused, list) and refused


@pytest.mark.parametrize("node, query", READS)
def test_a_read_only_account_reads_a_complete_table(public, monkeypatch, node, query):
    text = TRIAGE[node][query]["text"]
    result, wire = ssh_read(public, monkeypatch, query, text)
    assert wire.commands == [fabric_engine.SYS_INFO, "enable", fabric_engine.BOOT_FLAGS, "show cli username observer",
                             CATALOG.QUERIES[query].command, fabric_engine.SOFTWARE]
    records, unknown, coverage = health().table(query, result["status"], result["untrusted_device_output"],
                                                 ports(node, query))
    assert unknown == [] and coverage["read_state"] == result["status"]
    if query in POE and not node.endswith("hw_4220"):
        assert result["ok"] and result["status"] == "not_applicable"
        assert records == [] and not coverage["applicable"] and not coverage["complete"]
    else:
        assert result["status"] == "ok"
        assert records and coverage["applicable"] and coverage["complete"]


@pytest.mark.parametrize("query", COMMANDS)
def test_only_a_complete_read_of_a_complete_table_is_complete(query):
    text, names = TRIAGE["triage_9.3.3.0/hw_4220"][query]["text"], ports("triage_9.3.3.0/hw_4220", query)
    state = reads().read_state(answer(text), query, text, {})
    records, _, coverage = health().table(query, state, text, names)
    assert state == "ok" and coverage["complete"]
    # An unfinished transport keeps the rows of a table that looks whole.
    state = reads().read_state(answer(text, complete=False), query, text, {})
    kept, _, coverage = health().table(query, state, text, names)
    assert state == "incomplete" and kept == records and not coverage["complete"]
    # A finished transport does not make a damaged table complete.
    damaged = text + "unexpected line\n"
    state = reads().read_state(answer(damaged), query, damaged, {})
    _, unknown, coverage = health().table(query, state, damaged, names)
    assert state == "ok" and unknown and not coverage["complete"]
    # A refused command has no rows, whatever the text says.
    refused = "% Invalid input detected at '^' marker.\n"
    state = reads().read_state(answer(refused, 1, False, "device_cli_error"), query, refused, {})
    assert state == "unsupported"
    records, _, coverage = health().table(query, state, text, names)
    assert records == [] and not coverage["complete"] and coverage["applicable"]


def test_named_ports_must_be_in_the_reply():
    text = TRIAGE["triage_9.3.3.0/hw_4220"]["port_errors_all"]["text"]
    assert health().table("port_errors_all", "ok", text, ["1/1", "1/16"])[2]["complete"]
    assert not health().table("port_errors_all", "ok", text, ["1/1", "1/99"])[2]["complete"]


@pytest.mark.parametrize("query", COMMANDS)
def test_only_the_poe_queries_can_be_not_applicable(query):
    text = "Info: Device is not a POE device\n"
    state = reads().read_state(answer(text), query, text, {})
    assert (state == "not_applicable") is (query in POE)


@pytest.mark.parametrize("ports", [None, [], ()])
def test_all_port_counters_without_a_port_list_are_not_verified(ports):
    text = TRIAGE["triage_9.3.3.0/hw_4220"]["port_errors_all"]["text"]
    records, unknown, coverage = health().table("port_errors_all", "ok", text, ports)
    assert len(records) == 16 and unknown == []
    assert coverage["complete"] is False and coverage["scope_verified"] is False


@pytest.mark.parametrize("query", POE)
def test_only_a_finished_reply_with_nothing_else_says_that_there_is_no_poe(query):
    text = TRIAGE["triage_9.3.3.0/hw_5320"][query]["text"]
    state = reads().read_state(answer(text), query, text, {})
    assert state == "not_applicable" and health().table(query, state, text)[2]["applicable"] is False
    # An unfinished reply with the same text.
    state = reads().read_state(answer(text, 2, False), query, text, {})
    records, _, coverage = health().table(query, state, text)
    assert state == "incomplete" and records == [] and coverage["applicable"] and not coverage["complete"]
    # The same line with other content of the reply.
    mixed = text + "Port 1/1 does not support DTE power\n"
    state = reads().read_state(answer(mixed), query, mixed, {})
    assert state != "not_applicable"
    _, _, coverage = health().table(query, state, mixed)
    assert coverage["applicable"] and not coverage["complete"]
