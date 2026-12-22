"""Exercise the strict registry through the MCP gateway and the Helper Unix worker."""

import asyncio
import json
import os
import ssl
from contextlib import ExitStack, nullcontext
from pathlib import Path
from types import SimpleNamespace

import httpx

from history_support import eos, exos, fortigate, history  # noqa: F401
from netops import access_tokens, gateway, ipc, state_seal, worker
from netops.files import write_private
from netops_core.disclosure_strict import strict_layer
from netops_helper import endpoint_worker, engine, proxy, strict_tools
from netops_core.plugins.ft.read import wifi_rest
from support.wifi_plugin import patch_get
from support.shells import patch_shell
from test_derived_visibility import _agent, flow, ipsec, locate_real, policies, rest, routing
from test_derived_visibility import safety, slb, switches, wifi
import test_eos_ports_ports as eos_ports
from test_fortios_diagnostics import INTERFACE, IP, Shell
from test_helper_cold_start import CALLS
from test_linux_real_output import IDENTITY as LINUX_IDENTITY
from test_nxos_forwarding_path_nxos_path import CAPTURES as NXOS_PATH_FIXTURES
from test_nxos_ports_nxos_ports import CAPTURES as VPC_FIXTURES, ROOT as NXOS_FIXTURES
from test_proxy_contracts import _device, _egress
from test_schema_read import PIN, registry
from test_snmp_table import ROOT, V3_RECORD

TOKEN = "synthetic-strict-helper-gateway-token"
EXOS_CONFIG = Path(__file__).parent / "fixtures/real/exos/switch-config-20261118/vm-running.out"


def test_helper_registry_through_mcp(tmp_path, monkeypatch, history):
    runtime = tmp_path / "run"
    (runtime / "helper").mkdir(parents=True)
    state = tmp_path / "state"
    role = state / "helper"
    role.mkdir(parents=True)
    (state / "gateway").mkdir()
    write_private(state / "gateway/token", access_tokens.record(TOKEN, os.urandom(state_seal.KEY_BYTES)))
    monkeypatch.setitem(worker.UIDS, "helper", os.geteuid())
    monkeypatch.setitem(worker.UIDS, "gateway", os.geteuid())
    monkeypatch.setattr(worker, "TARGET_LOCK_ROLES", frozenset())
    monkeypatch.setattr(os, "getgroups", lambda: [])
    monkeypatch.setattr(worker, "role_environment", lambda name: role)
    monkeypatch.setattr(worker, "RUNTIME", runtime)
    monkeypatch.setattr(ipc, "RUNTIME", runtime)
    monkeypatch.setattr(worker, "STATE", state)
    monkeypatch.setattr(gateway, "STATE", state)
    monkeypatch.setattr(engine, "_lane_directory", lambda: tmp_path / "lanes")

    linux = dict(_device({"account_role": "read-only", "ssh_platform": "linux", "enabled_queries": ["hostname"],
                          "sftp_roots": ["/safe"], "snmp_credential": "local-agent",
                          "egress": dict(_egress(), addresses=["127.0.0.1"], allow_icmp=True, allow_dns=True,
                                         tls_server_names=[])}, "linux"), name="linux", address="127.0.0.1")
    linux["host_key_fingerprint"] = safety.HOST_KEY_PIN
    switch = exos("switch", 11)
    switch["helper"]["read_inventory"].update(interfaces=["1"], services=["s0"], config_access=["read", "compare"])
    eos_keys = [key + "_ro" for key in ("version", *eos_ports.TRIAGE_COMMON, *eos_ports.ETHERNET_TRIAGE)]
    eos_entries = [eos_ports.INDEX[key] for key in eos_keys]
    port_switch = eos("port-switch", 18, enabled=[entry["query"] for entry in eos_entries])
    port_switch["helper"]["read_inventory"]["interfaces"] = ["Ethernet2"]
    fw = fortigate("device-a", 12, enabled=tuple(dict.fromkeys(("system_status", *wifi.QUERIES))))
    fw.pop("host_key")
    fw["host_key_fingerprint"] = PIN
    fw["helper"].update(fortios_rest_credential="local-rest", fortios_rest_certificate_sha256="a" * 64)
    fw["helper"]["egress"]["tcp_ports"].append(443)
    fw["helper"]["read_inventory"].update(schema_paths=["firewall address"], diagnostic_recipes=["ping"],
                                          addresses=[IP], interfaces=[INTERFACE])
    nexus = [dict(_device({"account_role": "read-only", "ssh_platform": "cisco_nxos", "device_types": ["switch"],
                           "enabled_queries": ["version", "vpc_status", "vpc_member_consistency"],
                           "egress": dict(_egress(), addresses=[f"192.0.2.{number}"])}, "cisco_nxos"),
                  name=f"peer-{letter}", address=f"192.0.2.{number}") for letter, number in (("a", 13), ("b", 14))]
    path_port, path_address = "Ethernet1/2", "203.0.113.1"
    nexus[0]["helper"]["enabled_queries"].extend(
        ("interface_details", "route_lookup", "stp_interface_detail", "lldp_neighbor_interface",
         "forwarding_ipv4_route", "ipv4_access_lists_summary", "arp_table"))
    nexus[0]["helper"]["read_inventory"] = {"interfaces": [path_port], "addresses": [path_address]}
    routing_fw = fortigate("routing-fw", 15, enabled=tuple(dict.fromkeys((*routing.COMMANDS.values(), *flow.QUERIES))))
    routing_fw.pop("host_key")
    routing_fw["helper"]["read_inventory"]["addresses"] = [IP, routing.ADDRESS, flow.SRC, flow.DST]
    vpn_fw = fortigate("vpn-fw", 16, enabled=ipsec.ALL_ENABLED)
    vpn_fw.pop("host_key")
    vpn_fw["helper"]["read_inventory"]["ipsec_tunnels"] = [ipsec.UP]
    adc = dict(_device({"account_role": "read-only", "ssh_platform": "fortiadc",
                        "enabled_queries": ["system_status", *proxy.TRIAGE_SLB_REQUIRED_QUERIES],
                        "read_inventory": {"config_access": ["read"], "adc_vdoms": ["root"],
                                           "adc_virtual_servers": [slb.SVS]},
                        "rate_limit": {"requests": 60, "window_seconds": 60},
                        "egress": dict(_egress(), addresses=["192.0.2.17"], tcp_ports=[22])}, "fortiadc"),
               name="adc", address="192.0.2.17")

    manifest, _ = registry(tmp_path)
    monkeypatch.setenv("NETOPS_SCHEMA_REGISTRY", str(manifest))
    with monkeypatch.context() as sftp:
        safety._fake_sftp(tmp_path, sftp, said="Connected to 127.0.0.1.\n")
        sftp_path = os.environ["PATH"]
    monkeypatch.setenv("PATH", sftp_path)
    monkeypatch.setattr(engine.core_hostkey, "scan", safety.offered_scan())
    history.answers["hostname"] = (0, "fixture-host\n")
    history.answers["uname -a"] = (0, LINUX_IDENTITY)
    shell = Shell("ping")
    monkeypatch.setattr(engine, "_fortinet_operation", lambda *a, **k: nullcontext(SimpleNamespace(
        session=lambda *a, **k: shell, cleanup_shell=lambda *a: shell)))
    patch_shell(monkeypatch, engine, lambda session: session)
    monkeypatch.setattr(engine, "ping", lambda *a, **k: SimpleNamespace(
        is_alive=True, packets_sent=1, packets_received=1, packet_loss=0, min_rtt=1, avg_rtt=1, max_rtt=1, jitter=0))
    monkeypatch.setattr(engine.socket, "create_connection", lambda *a, **k: ExitStack())
    tls_peer = SimpleNamespace(minimum_version=ssl.TLSVersion.TLSv1_2, wrap_socket=lambda *a, **k: wrapped_tls())
    monkeypatch.setattr(ssl, "create_default_context", lambda *a, **k: tls_peer)

    wifi_get = rest.fake_get(monkeypatch)
    rest_answers = {wifi_rest.POLICY_HITS: policies.document(),
                    wifi_rest.SWITCH_STATUS: switches.document("managed_switch_status"),
                    wifi_rest.SWITCH_HEALTH: switches.document("managed_switch_health")}

    def get(auth, path, **options):
        if path in rest_answers:
            return rest_answers[path]
        return wifi_get(auth, path, **options)

    patch_get(monkeypatch, get)
    switch_answers = {**{cmd: text for cmd, (_, text) in history.answers.items()},
                      **locate_real.answers(locate_real.HOME_1),
                      "show configuration": EXOS_CONFIG.read_text()}
    fw_answers = {
        "get system status": "Version: FortiGate-VM64-KVM v8.0.0,build0167,release\nCurrent virtual domain: root\n",
        "show full-configuration": 'config firewall address\n edit "test"\n set comment "fixture"\n next\nend\n',
        "get system arp": wifi.fixture("system_arp"),
        "get wireless-controller wtp-status": wifi.fixture("wtp_status"),
        "get wireless-controller vap-status": wifi.fixture("vap_status"),
        "get wireless-controller scan": wifi.fixture("scan"),
    }
    routing_outputs = routing.live_outputs("route_default")
    flow_outputs = flow.outputs()
    routing_answers = {**{cmd: flow_outputs[key] for cmd, key in flow.COMMANDS.items()},
                       **{cmd: routing_outputs[key] for cmd, key in routing.COMMANDS.items()}}
    vpn_answers = {cmd: ipsec.cleaned(name) for cmd, name in ipsec.OUTPUTS.items()}
    adc_answers = {"get system status": slb.STATUS, "get system performance": slb.PERF,
                   slb.VS_STAT_COMMAND: slb.exec_body("vs_stat_schedule_exec.txt"),
                   slb.SLB_LOAD_COMMAND: slb.exec_body("slb_load_schedule_exec.txt"),
                   **{"show full-configuration " + section: body for section, body in slb.schedule_views().items()}}
    path_answers = {f"show interface {path_port}": ("port", 0), f"show ip route {path_address}": ("rib", 0),
                    f"show spanning-tree interface {path_port} detail": ("stp", 0),
                    f"show lldp neighbors interface {path_port} detail": ("lldp", 244),
                    "show forwarding ipv4 route": ("fib", 244), "show ip access-lists summary": ("acl", 0),
                    "show ip arp": ("arptable", 0)}
    port_answers = {entry["command"]: (entry["rc"], eos_ports.text(key))
                    for key, entry in zip(eos_keys, eos_entries, strict=True)}
    replies = {"switch": switch_answers, "device-a": fw_answers, "routing-fw": routing_answers,
               "vpn-fw": vpn_answers, "adc": adc_answers}

    def ssh(auth, platform, command, *, stdout_consumer=None, **options):
        if auth.alias == "port-switch":
            return port_answers[command]
        if auth.alias in replies:
            answer = replies[auth.alias][command]
            if stdout_consumer is not None:
                stdout_consumer(answer.encode())
                return 0, ""
            return 0, answer
        if auth.alias == "linux":
            return history.answers[command]
        if command in path_answers:
            suffix, rc = path_answers[command]
            return rc, (NXOS_PATH_FIXTURES / f"nexus9300v-{suffix}").read_text()
        if command == "show version":
            return 0, (NXOS_FIXTURES / "identity/cisco_nxos.txt").read_text()
        capture = {"show vpc brief": "brief", "show vpc consistency-parameters vpc 128": "member"}[command]
        return 0, (VPC_FIXTURES / f"{auth.alias}-vpc-{capture}.out").read_text()

    monkeypatch.setattr(engine, "read_from_device", ssh)
    monkeypatch.setattr(engine, "_sequence_read", lambda *a, **k: (0, wifi.fixture("log_display_wireless")))
    # The locator runs here with the real authorization decoder so it can replay SSH.
    monkeypatch.setattr(endpoint_worker, "call", lambda targets, endpoint, context:
                        engine._locate_endpoint_run(endpoint_worker.decode(targets, context), endpoint))

    async def exercise():
        ports = []
        agent, sock, _ = _agent(ports)
        worker_task = None
        try:
            linux["helper"]["egress"]["udp_ports"] = ports
            linux["helper"]["egress"]["tcp_ports"] = [22, 443]
            history.configure(linux, switch, fw, *nexus, routing_fw, vpn_fw, adc, port_switch)
            vault = json.loads(Path(proxy.VAULT).read_text())
            vault["credentials"].update({"local-agent": V3_RECORD, "local-rest": {
                "kind": "api-token", "login": None, "value": "synthetic-helper-rest-fixture"}})
            write_private(role / "vault.json", json.dumps(vault).encode())
            write_private(role / "inventory.json", Path(proxy.INVENTORY).read_bytes())
            monkeypatch.setattr(proxy, "INVENTORY", role / "inventory.json")
            worker_task = asyncio.create_task(worker.run("helper"))
            async with asyncio.timeout(10):
                while not (runtime / "helper/worker.sock").exists():
                    if worker_task.done():
                        worker_task.result()
                    await asyncio.sleep(.01)
                boundary = await gateway.application({"audit": {"mode": "local"}}, ["helper"], [])

            cases = {name: args for name, args in CALLS.items() if name != "target_scope"}
            cases.update(
                vpc_compare={"targets": ["peer-a", "peer-b"], "vpc_id": "128"},
                locate_endpoint={"targets": ["switch"], "endpoint": "00:00:5e:00:53:11"},
                fortios_diagnostics={"target": "device-a", "recipe": "ping", "address": IP, "interface": INTERFACE},
                schema_read={"target": "device-a", "path": "firewall address"},
                wifi_triage={"target": "device-a", "mac": wifi.CLIENT, "summary": True},
                sftp_stat={"target": "linux", "remote_path": "/safe/log"},
                snmp_get={"target": "linux", "port": ports[0], "oids": [ROOT + ".1.2.1"]},
                snmp_walk={"target": "linux", "port": ports[0], "subtree": ROOT},
                wifi_rogue={"target": "device-a", "full": True},
                triage_port={"target": "port-switch", "interface": "Ethernet2"},
                triage_nxos_path={"target": "peer-a", "interface": path_port, "address": path_address},
                triage_flow={"target": "routing-fw", **flow.FLOW},
                triage_routing={"target": "routing-fw", "address": routing.ADDRESS},
                triage_vpn={"target": "vpn-fw", "tunnel": ipsec.UP},
                triage_slb={"target": "adc", "virtual_server": slb.SVS},
            )
            for name in ("wifi_clients", "wifi_aps_live", "fortiswitch_overview", "firewall_policy_hits"):
                cases[name] = {"target": "device-a"}
            assert set(cases) == set(strict_tools.TOOLS)
            async with boundary.app.router.lifespan_context(boundary.app), httpx.AsyncClient(
                transport=httpx.ASGITransport(app=boundary), base_url="https://strict.example.invalid",
                headers={"Authorization": "Bearer " + TOKEN, "Accept": "application/json, text/event-stream",
                         "MCP-Protocol-Version": "2025-03-26"},
            ) as client:
                async def call(number, name, args):
                    response = await client.post("/mcp", json={"jsonrpc": "2.0", "id": number, "method": "tools/call",
                                                 "params": {"name": name, "arguments": args}})
                    return response.json()["result"]

                # The registry's config_backup case provides the second archive for config_drift.
                first_backup = await call(0, "config_backup", cases["config_backup"])
                assert not first_backup["isError"] and first_backup["structuredContent"]["ok"]
                snapshot = None
                for number, (name, args) in enumerate(cases.items(), 1):
                    if name == "config_diff" and snapshot is not None:
                        args = {**args, "base_snapshot": snapshot, "other_snapshot": snapshot}
                    result = await call(number, name, args)
                    if name == "config_read":
                        snapshot = result.get("structuredContent", {}).get("snapshot_id")
                    yield name, result
        finally:
            if worker_task is not None:
                worker_task.cancel()
                await asyncio.gather(worker_task, return_exceptions=True)
            agent.close_dispatcher()
            sock.close()

    async def check():
        failures = []
        async for name, result in exercise():
            try:
                assert_result(name, result)
            except AssertionError as error:
                failures.append(f"{name}: {error}")
        assert not failures, "\n".join(failures)

    asyncio.run(check())


def wrapped_tls():
    context = ExitStack()
    context.getpeercert = lambda binary_form=False: b"fixture DER" if binary_form else {}
    context.cipher = lambda: ("TLS_AES_256_GCM_SHA384",)
    context.version = lambda: "TLSv1.3"
    return context


def assert_result(name, result):
    handling = strict_tools.TOOLS[name]
    content = result["content"]
    if name == "ftp_list":
        assert result["isError"] and content[0]["text"].startswith("unencrypted_protocol")
        return
    assert "disclosure_not_applied" not in json.dumps(content), content
    if handling.status == strict_tools.PENDING and result["isError"]:
        assert name not in {"network_overview", "triage_health"}, content
        return  # The registry preserves errors from declared tools.
    structured = result["structuredContent"]
    if name == "triage_nxos_path":
        # The capture includes unsupported NX-OS LLDP and forwarding-table commands.
        assert result["isError"] and structured["verdict"] == "incomplete"
        assert structured["rib_status"] == "route_observed"
    else:
        assert not result["isError"], content
    expected_layer = strict_tools.NO_DEVICE_TEXT if handling.projection == strict_tools.NO_DEVICE_TEXT else strict_layer()
    assert structured["strict_layer"] == expected_layer
    assert structured["security_modes"]["disclosure"] == "strict"
    assert structured["security_modes"]["disclosure_source"] == "default"
    assert "disclosure_summary" in structured and isinstance(structured["strict_coverage"], str)
    if name == "config_diff":
        assert structured["identical"] and structured["strict_coverage"] == "allowlist"
    if name == "config_drift":
        assert structured["ok"] and structured["strict_coverage"] == "allowlist"
        assert structured["base_snapshot"] != structured["other_snapshot"]
        assert structured["hidden_lines_compared"] is False and "secrets_changed" not in structured
    if handling.status == strict_tools.PENDING:
        assert structured["strict_coverage"] == "none"
        assert set(structured) <= strict_tools.WITHHELD_METADATA | {
            *gateway.PROJECTION_DEFAULTS, "security_modes", "device_output_trust"}
