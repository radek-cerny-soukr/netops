"""The Helper and the Cisco layer joined as they run: only the SSH exec, the host-key scan and the audit are doubles.

Expected values were measured on the release before the move of the Cisco rules. Calls that must work as the first
request of a process run in a new interpreter, because any earlier import could bind the services they need."""

import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from netops_helper import configuration, engine, proxy, read_policy, server, tables
from test_proxy_contracts import _configure, _device, _inventory, _request, _section, _write

REAL = Path(__file__).parent / "fixtures/real"
JUNOS = "juniper_junos_els/junos_config_vjunosswitch_26.2R1.7/"
VERSION = {
    "cisco_ios": "cisco_ios/iosv_15.9.3M12/version.txt",
    "cisco_xe": "cisco_xe/iolxe_17.18.2/version.txt",
    "cisco_nxos": "cisco_nxos/nexus9300v_9.3.12/version.txt",
    "arista_eos": "arista_eos/ceos_4.36.1F/version.txt",
    "juniper_junos_els": JUNOS + "version_admin.out",
}
RUNNING = {
    "cisco_ios": "cisco_ios/router-config/iosv-running.out",
    "cisco_xe": "cisco_xe/xe-config/iol-xe-switch-running.out",
    "cisco_nxos": "cisco_nxos/nxos_config_9.3.12/nexus9300v-running.out",
    "arista_eos": "arista_eos/eos_config_ceos_4.36.1F/running.out",
    "juniper_junos_els": JUNOS + "config_display_set_admin.out",
}
CISCO = ("cisco_ios", "cisco_xe", "cisco_nxos")
GATE_PATHS = ("INVENTORY", "VAULT", "EGRESS_POLICY", "RUNNER")
COUNT = "show configuration | display set | match ACCESS-DENIED | count"


def gate_paths():
    return [getattr(proxy, name) for name in GATE_PATHS]


@pytest.fixture(scope="module")
def original_paths():
    return gate_paths()


@pytest.fixture(autouse=True)
def restored_paths(monkeypatch, original_paths):
    """`enroll` points the gate at files of one case; the next case must not inherit them."""
    for name in GATE_PATHS:
        monkeypatch.setattr(proxy, name, getattr(proxy, name))


def text(name):
    return (REAL / name).read_text()


def enroll(folder, profile, queries, inventory):
    path, *_ = _configure(proxy, folder)
    section = dict(_section(), ssh_platform=profile, snmp_credential=None, enabled_queries=list(queries),
                   read_inventory=inventory, rate_limit={"requests": 60, "window_seconds": 60},
                   fortios_output_standard_verified=False)
    section["egress"]["tcp_ports"].append(22)
    _write(path, _inventory(_device(section, profile)))


@pytest.fixture
def ask(tmp_path, monkeypatch):
    """One public call through the proxy and the server to the replayed device."""
    commands = []

    def call(profile, tool, args, *, queries=("version",), inventory=None, answers=None):
        replies = {"show version": text(VERSION[profile]), COUNT: "Count: 0 lines\n", **(answers or {})}

        def run(host, port, login, credential, key, command, *, stdout_consumer=None, **options):
            command = command.removesuffix(" | no-more") if command not in replies else command
            commands.append(command)
            data = replies[command].encode()
            if stdout_consumer is None:
                return engine.core_ssh.Result(0, data, "", "", "")
            for start in range(0, len(data), 97):
                stdout_consumer(data[start:start + 97])
            return engine.core_ssh.Result(0, b"", "", "", "")

        monkeypatch.setattr(engine.core_ssh, "run_command", run)
        monkeypatch.setattr(engine, "host_key_line", lambda *args: "pinned-test-key")
        monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
        enroll(tmp_path, profile, queries, inventory or {})
        gate = proxy.Proxy()
        refused = []
        gate._emit = refused.append
        forwarded = gate.request(_request(1, tool, {"target": "device-a", **args}))
        assert forwarded is not None, refused
        request = json.loads(forwarded)["params"]
        return asyncio.run(server.mcp.call_tool(request["name"], request["arguments"])).structured_content

    return call, commands


def fresh(folder, script, *args):
    """The JSON that a new interpreter prints; it reads the enrollment of `folder`."""
    env = dict(os.environ, NETOPS_INVENTORY_PATH=str(folder / "inventory.json"),
               NETOPS_VAULT_PATH=str(folder / "vault.json"), NETOPS_RUNNER_PATH=str(folder / "runner.json"),
               NETOPS_EGRESS_POLICY_PATH=str(folder / "egress-policy.json"))
    done = subprocess.run([sys.executable, "-B", "-c", script, *map(json.dumps, args)], env=env, timeout=90,
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


@pytest.mark.parametrize("case", ["first", "second"])
def test_a_case_leaves_the_gate_paths_as_they_were(tmp_path, original_paths, case):
    assert gate_paths() == original_paths
    enroll(tmp_path, "cisco_ios", ("version",), {})
    assert all(path.parent == tmp_path for path in gate_paths())


# --- the engine services of the family functions -----------------------------------------------------------------

@pytest.mark.parametrize("profile", VERSION)
def test_capture_admits_only_the_bounded_consumer(profile):
    command = "show configuration | display set | no-more" if profile.startswith("juniper") else "show running-config"
    bounded = configuration.bounded_consumer(lambda data: None)
    assert engine._ios_capture_consumer(command, bounded, profile) is True
    assert engine._ios_capture_consumer(command, print, profile) is False
    assert engine._ios_capture_consumer("show tech-support", bounded, profile) is False


@pytest.mark.parametrize("profile", CISCO)
def test_page_names_the_firmware(ask, profile):
    call, commands = ask
    result = call(profile, "ssh_read", {"platform": profile, "query": "version"})
    assert result["ok"] and result["complete"], result
    assert set(commands) == {"show version"}
    assert PAGES[profile] == [result["total_bytes"], result["content_sha256"]]


@pytest.mark.parametrize("profile", RUNNING)
def test_configuration_read(ask, profile):
    call, commands = ask
    command = "show configuration | display set" if profile.startswith("juniper") else "show running-config"
    result = call(profile, "config_read", {"platform": profile, "section": "all", "include_all": True},
                  inventory={"config_access": ["read"]},
                  answers={command: text(RUNNING[profile]), command + " | no-more": text(RUNNING[profile])})
    assert result["ok"], result
    assert CONFIGURATIONS[profile] == [result["total_bytes"], result["content_sha256"]]


@pytest.mark.parametrize("profile", CISCO)
def test_configuration_section(ask, profile):
    call, _ = ask
    result = call(profile, "config_read", {"platform": profile, "section": "interface"},
                  inventory={"config_access": ["read"]}, answers={"show running-config": text(RUNNING[profile])})
    assert result["ok"], result
    assert SECTIONS[profile] == [result["total_bytes"], result["content_sha256"]]


# --- slot values -------------------------------------------------------------------------------------------------

def outcome(function, *args, **options):
    try:
        return function(*args, **options)
    except ValueError as error:
        return "ValueError: " + str(error)


@pytest.mark.parametrize("kind,value", [(kind, value) for kind, values in {
    "interface": ("Gi1/1", "bad name"), "vlan_id": ("10", "4095"), "vpc_id": ("4096", "0"),
    "mac_literal": ("0000.5e00.5301", "0000"), "ip_literal": ("192.0.2.1", "192.0.2.0/24"), "vrf": ("BLUE", "a b"),
    "routing_instance": ("BLUE", ""), "etherchannel_group_id": ("128", "129"),
    "cisco_ios_interface": ("Gi1/0/1", "Ethernet1/2/3/4/5"), "cisco_xe_interface": ("Te1/1/1", "port 1"),
    "cisco_nxos_interface": ("Ethernet1/2", "Gi1/0/1"), "arista_eos_interface": ("Ethernet1", "Gi1/0/1"),
    "junos_interface": ("ge-0/0/1", "Gi1/0/1"),
}.items() for value in values])
def test_slot_values(kind, value):
    assert outcome(read_policy._validate_slot, value, kind) == SLOTS[f"{kind} {value}"]


def test_slot_values_in_the_gate_load_no_engine(tmp_path):
    enroll(tmp_path, "cisco_ios", ("version",), {})
    assert fresh(tmp_path, """
import json, sys
from netops_helper import proxy
values = [proxy.validate_template_slot(*pair) for pair in json.loads(sys.argv[1])]
print(json.dumps([values, "netops_helper.engine" in sys.modules]))
""", [("0000.5e00.5301", "mac_literal"), ("10", "vlan_id"), ("Gi1/1", "interface")]) == [
        ["00:00:5e:00:53:01", "10", "Gi1/1"], False]


# --- the query of one port ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("profile", CISCO)
def test_port_requests(profile):
    port = "Ethernet1/2" if profile == "cisco_nxos" else "Gi1/0/1"
    names = ("port_rates", "stp_port_counters", "poe_port", "optics_port", "cdp_neighbor", "lldp_neighbor", "lag_member")
    found = {f"{table} {value}": outcome(tables.request, profile, table, interface=value)
             for table in names for value in (port, "bad name")}
    assert json.loads(json.dumps(found)) == PORTS[profile]


# --- the first request of a proxy --------------------------------------------------------------------------------

GATE = """
import json, sys
from netops_helper import proxy

gate, refused, answers = proxy.Proxy(), [], []
gate._emit = refused.append
for number, (tool, arguments) in enumerate(json.loads(sys.argv[1])):
    line = json.dumps({"jsonrpc": "2.0", "id": number, "method": "tools/call",
                       "params": {"name": tool, "arguments": {"target": "device-a", **arguments}}})
    before = [len(history.get("device-a", ())) for history in (gate.rate_history, gate.triage_history)]
    forwarded = gate.request(line)
    after = [len(history.get("device-a", ())) for history in (gate.rate_history, gate.triage_history)]
    answers.append([forwarded is not None, [b - a for a, b in zip(before, after)],
                    *(reply["error"]["code"] for reply in refused)])
    refused.clear()
print(json.dumps([answers, "netops_helper.engine" in sys.modules]))
"""
PATH_QUERIES = ("version", "interface_details", "route_lookup", "stp_interface_detail", "lldp_neighbor_interface",
                "forwarding_ipv4_route", "ipv4_access_lists_summary", "arp_table", "vpc_status", "interface_errors")


def path(port, address="192.0.2.99"):
    return "triage_nxos_path", {"interface": port, "address": address}


@pytest.fixture
def nexus(tmp_path):
    enroll(tmp_path, "cisco_nxos", PATH_QUERIES,
           {"interfaces": ["Ethernet1/2", "Port-channel128"], "addresses": ["192.0.2.99"]})
    return tmp_path


@pytest.mark.parametrize("port,cost", [("Ethernet1/2", 15), ("Port-channel128", 17)])
def test_path_is_the_first_request(nexus, port, cost):
    assert fresh(nexus, GATE, [path(port)]) == [[[True, [cost, cost]]], False]


def test_path_does_not_depend_on_earlier_requests(nexus):
    errors = "switch_read", {"table": "interface_errors", "interface": "Ethernet1/2"}
    first = path("Ethernet1/2")
    (alone,), _ = fresh(nexus, GATE, [first])
    for requests in ([errors, first], [first, errors]):
        answers, _ = fresh(nexus, GATE, requests)
        assert answers[requests.index(first)] == alone == [True, [15, 15]] and answers[requests.index(errors)][0]


@pytest.mark.parametrize("arguments", [path("Ethernet1/3"), path("Ethernet1/2", "192.0.2.98"), path("Gi1/0/1")])
def test_path_outside_the_enrollment_is_refused(nexus, arguments):
    # A port that is no NX-OS port at all is an invalid argument; the others are outside the enrolled scope.
    code = -32602 if arguments == path("Gi1/0/1") else -32009
    assert fresh(nexus, GATE, [arguments]) == [[[False, [0, 0], code]], False]


@pytest.mark.parametrize("profile", CISCO)
def test_port_errors_are_the_first_request(tmp_path, profile):
    port = "Ethernet1/2" if profile == "cisco_nxos" else "GigabitEthernet1/0/1"
    enroll(tmp_path, profile, ("version", "interface_errors",
                               "interface_details" if profile == "cisco_nxos" else "interfaces_details"),
           {"interfaces": [port]})
    assert fresh(tmp_path, GATE, [("switch_read", {"table": "interface_errors", "interface": port})]) == ERRORS[profile]


# --- the configuration budget before the host exists -------------------------------------------------------------

BUDGET = """
import json, sys
from netops_helper import configuration, plugin_host

profile, name, direct = json.loads(sys.argv[1])
if direct:
    from netops_helper import config_indented
    redactor = config_indented.NxosStreamRedactor
else:
    from netops_helper import engine
    redactor = engine._ios_family_redactor(profile)
config_cisco_projection = plugin_host.cs_layer("read.config_cisco_projection")


def read():
    stream = redactor([], "all")
    with open(name, "rb") as source:
        while data := source.read(97):
            stream.feed(data)
    return stream.finish()[0]


def outcome(function, *args):
    try:
        return function(*args)
    except Exception as error:
        return [type(error).__name__, str(error)]


content = read()
selected, matches = config_cisco_projection.select(content, profile, "interface", [])
configuration._HISTORY_STAGED_BYTES.set(1 << 50)
print(json.dumps([content.total, selected.total, matches, outcome(read),
                  outcome(config_cisco_projection.select, content, profile, "interface", []),
                  plugin_host.host.cache_info().currsize]))
"""


@pytest.mark.parametrize("profile", CISCO)
def test_budget_is_bound_before_the_first_stream(tmp_path, profile):
    enroll(tmp_path, profile, ("version",), {})
    assert fresh(tmp_path, BUDGET, [profile, str(REAL / RUNNING[profile]), False]) == BUDGETS[profile]


def test_budget_is_bound_before_the_first_direct_nxos_stream(tmp_path):
    profile = "cisco_nxos"
    enroll(tmp_path, profile, ("version",), {})
    assert fresh(tmp_path, BUDGET, [profile, str(REAL / RUNNING[profile]), True]) == BUDGETS[profile]


# --- measured on the previous release ----------------------------------------------------------------------------
PAGES = {'cisco_ios': [1671, '3949281176424fcd540f7839ccfc183df5aafa2b99ad63a9f310c34e92860279'],
 'cisco_xe': [1492, 'e36e93c735f0f87d8c19042f8200c012bdbd92f18384a253c7e840d098bf382f'],
 'cisco_nxos': [1148, '4945132b0065e08b53fc0d56ff3263603470fb87055588897f8e4b1eba3ef11d']}
CONFIGURATIONS = {'cisco_ios': [5868, '0ef21fb41d8fa823b0099c5402a202a87a55f165ee84cf38bf4e5411a900adc0'],
 'cisco_xe': [2433, '2e9f00cfacc09662b2b8c54fed993d8ad0987c081f1c9c849fc3c87c82fb7bdf'],
 'cisco_nxos': [3797, '5e67a5f0b5aae93a3841d67fa3b09e1ba02411eecb2d10398422fd5ebedbf28a'],
 'arista_eos': [2037, '8b9e1d510dc9930cf35520e078e800c3b5f4f7032ade33a88218964948ea0deb'],
 'juniper_junos_els': [3204, '0ac5c90564b8c59b1c05fb8e30bb023a1733fb6d29e49b2432ea5720f43c9943']}
SECTIONS = {'cisco_ios': [518, 'ad14c903f088306fa2bfcb2e07db7a9b7c1fb573d2dedd6c44e7510b1e8d504b'],
 'cisco_xe': [555, '0f320af433edf3ac933281be5ee7abe8d99909ac5d23aa5d2e36717061792b27'],
 'cisco_nxos': [1863, '979c522c4616802a74ce186c6419401b1a1775073cbaa883757c5c6136aa6806']}
SLOTS = {'interface Gi1/1': 'Gi1/1',
 'interface bad name': 'ValueError: invalid typed interface value',
 'vlan_id 10': '10',
 'vlan_id 4095': 'ValueError: invalid typed vlan_id value',
 'vpc_id 4096': '4096',
 'vpc_id 0': 'ValueError: invalid typed vpc_id value',
 'mac_literal 0000.5e00.5301': '00:00:5e:00:53:01',
 'mac_literal 0000': 'ValueError: invalid MAC literal',
 'ip_literal 192.0.2.1': '192.0.2.1',
 'ip_literal 192.0.2.0/24': 'ValueError: invalid typed ip_literal value',
 'vrf BLUE': 'BLUE',
 'vrf a b': 'ValueError: invalid typed vrf value',
 'routing_instance BLUE': 'BLUE',
 'routing_instance ': 'ValueError: invalid typed routing_instance value',
 'etherchannel_group_id 128': '128',
 'etherchannel_group_id 129': 'ValueError: invalid typed etherchannel_group_id value',
 'cisco_ios_interface Gi1/0/1': 'GigabitEthernet1/0/1',
 'cisco_ios_interface Ethernet1/2/3/4/5': 'ValueError: invalid typed cisco_ios_interface value',
 'cisco_xe_interface Te1/1/1': 'TenGigabitEthernet1/1/1',
 'cisco_xe_interface port 1': 'ValueError: invalid typed cisco_xe_interface value',
 'cisco_nxos_interface Ethernet1/2': 'Ethernet1/2',
 'cisco_nxos_interface Gi1/0/1': 'ValueError: invalid typed cisco_nxos_interface value',
 'arista_eos_interface Ethernet1': 'ValueError: invalid typed arista_eos_interface value',
 'arista_eos_interface Gi1/0/1': 'ValueError: invalid typed arista_eos_interface value',
 'junos_interface ge-0/0/1': 'ge-0/0/1',
 'junos_interface Gi1/0/1': 'ValueError: invalid typed junos_interface value'}
PORTS = {'cisco_ios': {'port_rates Gi1/0/1': ['interface_details', {'interface': 'GigabitEthernet1/0/1'},
                                      {'port': 'GigabitEthernet1/0/1'}],
               'port_rates bad name': 'ValueError: invalid typed cisco_ios_interface value',
               'stp_port_counters Gi1/0/1': ['stp_interface_detail', {'interface': 'GigabitEthernet1/0/1'}, {}],
               'stp_port_counters bad name': 'ValueError: invalid typed cisco_ios_physical_interface value',
               'poe_port Gi1/0/1': ['power_inline_detail', {'interface': 'GigabitEthernet1/0/1'},
                                    {'port': 'GigabitEthernet1/0/1'}],
               'poe_port bad name': 'ValueError: invalid typed cisco_ios_physical_interface value',
               'optics_port Gi1/0/1': ['interface_transceiver', {'interface': 'GigabitEthernet1/0/1'},
                                       {'port': 'GigabitEthernet1/0/1'}],
               'optics_port bad name': 'ValueError: invalid typed cisco_ios_physical_interface value',
               'cdp_neighbor Gi1/0/1': ['cdp_neighbor_interface', {'interface': 'GigabitEthernet1/0/1'}, {}],
               'cdp_neighbor bad name': 'ValueError: invalid typed cisco_ios_physical_interface value',
               'lldp_neighbor Gi1/0/1': ['lldp_neighbor_interface', {'interface': 'GigabitEthernet1/0/1'}, {}],
               'lldp_neighbor bad name': 'ValueError: invalid typed cisco_ios_physical_interface value',
               'lag_member Gi1/0/1': ['lacp_internal', {}, {'port': 'GigabitEthernet1/0/1'}],
               'lag_member bad name': 'ValueError: invalid typed interface value'},
 'cisco_xe': {'port_rates Gi1/0/1': ['interface_details', {'interface': 'Gi1/0/1'}, {'port': 'GigabitEthernet1/0/1'}],
              'port_rates bad name': 'ValueError: invalid typed cisco_xe_interface value',
              'stp_port_counters Gi1/0/1': ['stp_interface_detail', {'interface': 'Gi1/0/1'},
                                            {'port': 'GigabitEthernet1/0/1'}],
              'stp_port_counters bad name': 'ValueError: invalid typed cisco_xe_physical_interface value',
              'poe_port Gi1/0/1': ['power_inline_detail', {'interface': 'Gi1/0/1'}, {'port': 'GigabitEthernet1/0/1'}],
              'poe_port bad name': 'ValueError: invalid typed cisco_xe_physical_interface value',
              'optics_port Gi1/0/1': ['interface_transceiver', {'interface': 'Gi1/0/1'},
                                      {'port': 'GigabitEthernet1/0/1'}],
              'optics_port bad name': 'ValueError: invalid typed cisco_xe_physical_interface value',
              'cdp_neighbor Gi1/0/1': ['cdp_neighbor_interface', {'interface': 'Gi1/0/1'},
                                       {'local_port': 'GigabitEthernet1/0/1'}],
              'cdp_neighbor bad name': 'ValueError: invalid typed cisco_xe_physical_interface value',
              'lldp_neighbor Gi1/0/1': ['lldp_neighbor_interface', {'interface': 'Gi1/0/1'},
                                        {'local_port': 'GigabitEthernet1/0/1'}],
              'lldp_neighbor bad name': 'ValueError: invalid typed cisco_xe_physical_interface value',
              'lag_member Gi1/0/1': ['lacp_internal', {}, {'port': 'GigabitEthernet1/0/1'}],
              'lag_member bad name': 'ValueError: invalid typed interface value'},
 'cisco_nxos': {'port_rates Ethernet1/2': 'ValueError: filter does not apply to this table',
                'port_rates bad name': 'ValueError: invalid typed interface value',
                'stp_port_counters Ethernet1/2': ['stp_interface_detail', {'interface': 'Ethernet1/2'},
                                                  {'port': 'Ethernet1/2'}],
                'stp_port_counters bad name': 'ValueError: invalid typed cisco_nxos_interface value',
                'poe_port Ethernet1/2': 'ValueError: filter does not apply to this table',
                'poe_port bad name': 'ValueError: invalid typed interface value',
                'optics_port Ethernet1/2': ['interface_transceiver', {'interface': 'Ethernet1/2'},
                                            {'port': 'Ethernet1/2'}],
                'optics_port bad name': 'ValueError: invalid typed cisco_nxos_non_subinterface value',
                'cdp_neighbor Ethernet1/2': ['cdp_neighbor_interface', {'interface': 'Ethernet1/2'},
                                             {'local_port': 'Ethernet1/2'}],
                'cdp_neighbor bad name': 'ValueError: invalid typed cisco_nxos_interface value',
                'lldp_neighbor Ethernet1/2': ['lldp_neighbor_interface', {'interface': 'Ethernet1/2'},
                                              {'local_port': 'Ethernet1/2'}],
                'lldp_neighbor bad name': 'ValueError: invalid typed cisco_nxos_interface value',
                'lag_member Ethernet1/2': ['lacp_interface', {'interface': 'Ethernet1/2'}, {'port': 'Ethernet1/2'}],
                'lag_member bad name': 'ValueError: invalid typed cisco_nxos_non_subinterface value'}}
ERRORS = {'cisco_ios': [[[True, [2, 0]]], True], 'cisco_xe': [[[True, [2, 0]]], True], 'cisco_nxos': [[[True, [1, 0]]], True]}
BUDGETS = {'cisco_ios': [5868, 518, 9, ['ConfigurationBudgetError', 'configuration memory budget exhausted; output withheld'],
               ['ConfigurationBudgetError', 'configuration memory budget exhausted; output withheld'], 0],
 'cisco_xe': [2433, 555, 17, ['ConfigurationBudgetError', 'configuration memory budget exhausted; output withheld'],
              ['ConfigurationBudgetError', 'configuration memory budget exhausted; output withheld'], 0],
 'cisco_nxos': [3797, 1863, 70,
                ['ConfigurationBudgetError', 'configuration memory budget exhausted; output withheld'],
                ['ConfigurationBudgetError', 'configuration memory budget exhausted; output withheld'], 0]}
