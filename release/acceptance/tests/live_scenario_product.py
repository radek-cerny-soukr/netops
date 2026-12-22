"""Offline check of the Gateway calls of the 1.0.25 live scenario against the product code of one version.

Run by test_live_scenario_1025_product.py in a subprocess whose PYTHONPATH names the source of one release
(1.0.24 or 1.0.25) and its locked dependencies (the engine regression image):

    python -B live_scenario_product.py SPEC OUT

SPEC lists the calls the scenario sends (tool, arguments, role of the device) and the synthetic inventory of the
example input. Every call goes through the same checks as on the live Gateway, without a network:

- gateway: the inputSchema that the role publishes in tools/list (Helper through worker.HelperBridge.tools,
  Auditor including delegated_mcp, Admin) and the Gateway validation netops.gateway.argument_error;
- helper: worker.HelperBridge.call into the real proxy, FastMCP server and engine with the enrolled inventory.
  The OpenSSH client is a stand-in that records its start and fails like an unreachable host, Python sockets are
  refused, so a call that passed every argument and inventory check reaches the transport and stops there;
- admin: the Admin request validation netops_admin.request.parse_request of admin_preview and admin_apply;
- auditor CLI: netops_auditor.cli._parser and _inventory_record of `netops auditor collect`, the policy through
  netops_auditor.management.load_audit_policy as `auditor import-policy` validates it.

OUT receives one record per call. No secret, address or device text is real: the inventory is synthetic.
"""
import asyncio
import base64
import contextlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
from unittest.mock import patch

PASSWORD = "synthetic-probe-password-only"
FAKE_SSH = """#!{python}
import sys
with open({log!r}, "a") as stream:
    stream.write(" ".join(sys.argv[1:]) + "\\n")
sys.stderr.write("ssh: connect to host 192.0.2.40 port 22: No route to host\\n")
sys.exit(255)
"""
FAKE_KEYSCAN = """#!{python}
raise SystemExit(99)
"""
EGRESS = {"tcp_ports": [22], "udp_ports": [], "tcp_port_ranges": [], "udp_port_ranges": [], "allow_icmp": False,
          "allow_dns": False, "tls_server_names": []}


def _program(path, body):
    path.write_text(body.replace("{python}", sys.executable, 1), encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def host_keys(directory):
    """Synthetic host keys (ED25519, and RSA for the Switch Engine SHA-1 profile) and their pins."""
    from netops_core.hostkey import fingerprint_of
    keys = {}
    for kind in ("ed25519", "rsa"):
        path = Path(directory) / ("host-" + kind)
        subprocess.run(["ssh-keygen", "-q", "-t", kind, "-N", "", "-f", str(path)], check=True)
        algorithm, blob = path.with_suffix(".pub").read_text().split()[:2]
        keys[kind] = {"host_key": f"{algorithm} {blob}", "host_key_fingerprint": fingerprint_of(blob)}
    return keys


def inventory(spec, keys, version):
    """Helper inventory (version 2) of the synthetic devices of the example input."""
    devices = []
    for index, (alias, device) in enumerate(sorted(spec["helper"].items())):
        address = "192.0.2.%d" % (40 + index)
        key = keys["rsa" if device.get("legacy_ssh") else "ed25519"]
        platform = device["platform"]
        if platform == "exos" and version == "1.0.24":
            platform = "extreme_exos"
        helper = {"account_role": "read-only", "rate_limit": {"requests": 60, "window_seconds": 1},
                  "egress": dict(EGRESS, addresses=[address]), "ssh_platform": device["ssh_platform"],
                  "enabled_queries": device["queries"], "read_inventory": device.get("read_inventory", {})}
        helper.update(device.get("helper", {}))
        devices.append({"name": alias, "platform": platform, "address": address, "port": 22, "role": "lab",
                        "credential": "probe-ro", **key, "legacy_ssh": device.get("legacy_ssh"), "auditor": None,
                        "helper": helper})
    return {"version": 2, "devices": devices}


def auditor_inventory(spec, keys):
    """Auditor inventory of the instance collections: the FortiLink controller and its switch, FortiADC, EXOS."""
    devices = []
    for index, (alias, device) in enumerate(sorted(spec["auditor"].items())):
        section = {"channel": "ssh", "source": None, "required_sections": device["required_sections"],
                   "tls_fingerprint": None}
        if device["platform"] == "fortiswitch":
            section["fortilink"] = {"controller": device["controller"], "serial": device["serial"]}
            devices.append({"name": alias, "platform": "fortiswitch", "address": None, "port": None, "role": "lab",
                            "credential": "probe-audit", "host_key_fingerprint": None, "host_key": None,
                            "legacy_ssh": None, "helper": None, "auditor": section})
            continue
        key = keys["rsa" if device.get("legacy_ssh") else "ed25519"]
        devices.append({"name": alias, "platform": device["platform"], "address": "192.0.2.%d" % (80 + index),
                        "port": 22, "role": "lab", "credential": "probe-audit", **key,
                        "legacy_ssh": device.get("legacy_ssh"), "helper": None, "auditor": section})
    return {"version": 2, "devices": devices}


def error_of(result):
    """The refusal of a tools/call result: JSON-RPC error fields or the structured error code."""
    record = {"isError": bool(result.get("isError"))}
    structured = result.get("structuredContent")
    if isinstance(structured, dict):
        for name in ("error_code", "status", "strict_coverage"):
            if isinstance(structured.get(name), str):
                record[name] = structured[name]
        if structured.get("ok") is False:
            record["ok"] = False
    for item in result.get("content") or ():
        if isinstance(item, dict) and item.get("type") == "text":
            try:
                document = json.loads(item["text"])
            except ValueError:
                if record["isError"]:
                    record["message"] = item["text"][:200]
                continue
            if isinstance(document, dict) and "code" in document:
                record["code"] = document["code"]
                record["message"] = str(document.get("message", ""))[:200]
                data = document.get("data") if isinstance(document.get("data"), dict) else {}
                for name in ("category", "reason", "field"):
                    if isinstance(data.get(name), str):
                        record[name] = data[name]
            break
    return record


class Transport:
    """Records every attempt to reach a device: the OpenSSH stand-in and Python sockets."""

    def __init__(self, directory):
        self.log = Path(directory) / "ssh.log"
        self.sockets = 0

    def count(self):
        lines = self.log.read_text().splitlines() if self.log.exists() else []
        return len(lines) + self.sockets

    def refuse(self, *args, **kwargs):
        self.sockets += 1
        raise OSError(101, "Network is unreachable")


async def helper_calls(spec, state, version, out):
    from netops import gateway, worker
    from netops.files import write_private
    from netops_core.audit import Recorder
    from netops_core import security_modes
    from netops_helper import audit as helper_audit, disclosure, engine, proxy, server

    helper = state / "helper"
    helper.mkdir(mode=0o700, exist_ok=True)
    keys = host_keys(state)
    write_private(helper / "inventory.json", json.dumps(inventory(spec, keys, version)).encode())
    write_private(helper / "vault.json", json.dumps({"version": 2, "credentials": {
        "probe-ro": {"kind": "password", "login": "probe-user", "value": PASSWORD}}}).encode())
    # The enrolled inventory must load as the Helper loads it; its diagnostic is part of the result.
    from netops_helper import inventory as helper_inventory
    problems = {}
    try:
        entries = helper_inventory.load(helper / "inventory.json")
        for alias in spec["helper"]:
            try:
                helper_inventory.section(helper_inventory.device(entries, alias), {"probe-ro": "password"})
            except Exception as exc:  # the diagnostic names the field, never a secret
                problems[alias] = "%s: %s" % (type(exc).__name__, str(exc)[:300])
    except Exception as exc:
        problems["inventory"] = "%s: %s" % (type(exc).__name__, str(exc)[:300])
    out.append({"index": -1, "inventory": problems})
    transport = Transport(state)
    binaries = state / "bin"
    binaries.mkdir()
    _program(binaries / "ssh", FAKE_SSH.replace("{log!r}", repr(str(transport.log))))
    _program(binaries / "ssh-keyscan", FAKE_KEYSCAN)
    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.dict(os.environ, {"PATH": "%s:%s" % (binaries, os.environ.get("PATH", ""))}))
        stack.enter_context(patch.object(worker, "STATE", state))
        stack.enter_context(patch.object(proxy, "INVENTORY", helper / "inventory.json"))
        stack.enter_context(patch.object(helper_audit, "_RECORDER", Recorder(helper / "operations.jsonl", "helper")))
        stack.enter_context(patch.object(engine, "_sleep", lambda seconds: None))
        stack.enter_context(patch.object(socket.socket, "connect", transport.refuse))
        stack.enter_context(patch.object(socket, "create_connection", transport.refuse))
        if os.environ.get("PROBE_DEBUG"):
            import traceback

            def internal(*args, **kwargs):
                traceback.print_exc()
                return original(*args, **kwargs)
            original = proxy.InternalProxyError
            stack.enter_context(patch.object(proxy, "InternalProxyError", internal))
        bridge = worker.HelperBridge()
        descriptors = {d["name"]: d for d in await bridge.tools(server.mcp)}
        for call in spec["calls"]:
            if call["layer"] != "helper":
                continue
            record = {"index": call["index"]}
            descriptor = descriptors.get(call["tool"])
            if descriptor is None:
                record["gateway"] = {"error": "tool not published"}
                out.append(record)
                continue
            error = gateway.argument_error(descriptor["inputSchema"], call["arguments"])
            record["gateway"] = None if error is None else {
                "field": str(next(iter(error.absolute_path), "arguments")), "validator": error.validator}
            if error is None:
                mode = spec["helper"][call["device"]].get("disclosure", "strict")
                document = {"schema": security_modes.SCHEMA, "disclosure": mode}
                engine._HOST_KEY_LINE_CACHE.clear()
                before = transport.count()
                with disclosure.use(disclosure.Input(document)):
                    result = await bridge.call(server.mcp, call["tool"], call["arguments"])
                record["helper"] = dict(error_of(result), reached=transport.count() > before)
                if os.environ.get("PROBE_DEBUG"):
                    record["debug"] = result.get("structuredContent")
            out.append(record)


async def role_descriptors(role):
    if role == "admin":
        from netops_admin import mcp_server
        servers = [(mcp_server.mcp, False)]
    else:
        from netops_auditor import mcp_server
        servers = [(mcp_server.mcp, False), (mcp_server.delegated_mcp, True)]
    descriptors = {}
    for server, closed in servers:
        for tool in await server.list_tools():
            descriptor = tool.to_mcp_tool().model_dump(by_alias=True, exclude_none=True)
            if closed:
                descriptor["inputSchema"]["additionalProperties"] = False
            descriptors[descriptor["name"]] = descriptor
    return descriptors


async def role_calls(spec, state, out):
    from netops import gateway
    descriptors = {role: await role_descriptors(role) for role in ("admin", "auditor")}
    for call in spec["calls"]:
        if call["layer"] not in ("admin", "auditor"):
            continue
        record = {"index": call["index"]}
        descriptor = descriptors[call["layer"]].get(call["tool"])
        if descriptor is None:
            record["gateway"] = {"error": "tool not published"}
            out.append(record)
            continue
        error = gateway.argument_error(descriptor["inputSchema"], call["arguments"])
        record["gateway"] = None if error is None else {
            "field": str(next(iter(error.absolute_path), "arguments")), "validator": error.validator}
        if call["layer"] == "admin" and call["tool"] in ("admin_preview", "admin_apply"):
            from netops_admin.request import parse_request
            body = {k: v for k, v in call["arguments"].items() if k not in ("expected_plan_sha256", "admin_gate")}
            try:
                parse_request(json.dumps(body).encode())
                record["admin"] = None
            except Exception as exc:  # Rejected carries the reasons of the Admin validation
                record["admin"] = {"type": type(exc).__name__, "reasons": list(getattr(exc, "reasons", ()))[:3]}
        out.append(record)


def instance_calls(spec, state, out):
    from netops_auditor import cli, management
    (state / "auditor-keys").mkdir()
    keys = host_keys(state / "auditor-keys")
    path = state / "auditor-inventory.json"
    path.write_text(json.dumps(auditor_inventory(spec, keys)))
    for call in spec["calls"]:
        if call["layer"] != "instance":
            continue
        record = {"index": call["index"]}
        # `netops auditor collect ...`: the operator command hands the arguments after `auditor` to the Auditor CLI.
        argv = list(call["arguments"]["argv"])
        if argv[:1] == ["auditor"]:
            argv = argv[1:]
        policy = call["arguments"].get("policy")
        try:
            if policy is not None:
                document = state / "policy.json"
                document.write_text(json.dumps(policy))
                management.load_audit_policy(str(document), call["arguments"]["policy_platform"])
                argv[argv.index("--policy") + 1] = str(document)
            parsed = cli._parser().parse_args([*argv, "--tenant", "default", "--store", str(state / "store.sqlite"),
                                               "--inventory", str(path)])
            cli._inventory_record(parsed.inventory, parsed.device)
            record["auditor"] = None
        except BaseException as exc:  # argparse exits, inventory and policy errors
            record["auditor"] = {"type": type(exc).__name__, "message": str(exc)[:200]}
        out.append(record)


def main(spec_path, out_path):
    spec = json.loads(Path(spec_path).read_text())
    from netops import __version__
    out = []
    with tempfile.TemporaryDirectory() as directory:
        state = Path(directory)
        from netops import files
        with patch.object(files, "STATE", state):
            asyncio.run(helper_calls(spec, state, __version__, out))
            asyncio.run(role_calls(spec, state, out))
            instance_calls(spec, state, out)
    Path(out_path).write_text(json.dumps({"version": __version__, "calls": sorted(out, key=lambda r: r["index"])},
                                         indent=1, sort_keys=True))


if __name__ == "__main__":
    main(*sys.argv[1:3])
