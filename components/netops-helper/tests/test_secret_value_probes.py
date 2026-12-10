"""Secret value probes over the real Helper paths (docs/security/secret-classes.md).

The probes of netops-core/tests/fixtures/secret_value_probes.py are lines in the syntax of real device output with
invented values. FortiOS probes are appended to a complete configuration that the fake SSH transport returns to
the MCP ``config_read`` (worker bridge -> proxy -> server -> engine -> FortiOS capture -> response chain); Linux
probes are the output of an ``ssh_read`` of the Linux query that prints them, ``service_status`` (systemctl status) or
``service_logs_recent`` (journalctl -u), through the MCP ``ssh_read`` of the server with only the SSH exec replaced. No
redaction function is called directly or replaced. The sinks are the MCP answer, the snapshot cache, the saved
snapshot record, the audit file and, for ssh_read, the page cache. No form of a secret value may remain in a sink;
the network facts of a probe (``keep``) stay visible.
"""
from __future__ import annotations

import asyncio
from dataclasses import replace
import json
from pathlib import Path
import runpy

import pytest

from conftest import _target
from netops_core.audit import Recorder
from netops_core.secret_classes import classify
import netops_helper.audit as audit
from netops_helper import configuration, engine, server
from netops_helper.read_policy import READ_QUERIES
from test_config_diff_ios_family import _call, env  # noqa: F401 (pytest fixture)
from test_config_history_fortios import fortios_spec  # noqa: F401 (pytest fixture)
from test_secret_canaries import canary_forms

_PROBES = runpy.run_path(str(Path(__file__).resolve().parents[2] / "netops-core/tests/fixtures/secret_value_probes.py"))
PROBES = _PROBES["PROBES"]
probe_text = _PROBES["text"]


def _ids(probe):
    return probe["id"]


def leaks(sinks, values):
    return sorted("%s %s as %s" % (name, sink, form) for name, value in values.items()
                  for sink, content in sinks.items() for form, needle in canary_forms(value)
                  if needle and needle in content)


def taxonomy_class(text, value):
    """The class that the classifier of the taxonomy gives the value on its line (for the report)."""
    for line in text.splitlines():
        if value in line:
            verdict = classify(line[:line.index(value)], value, line=line)
            return "%s:%s" % (verdict.verdict, verdict.name)
    return "-"


def report(path, probe, sinks):
    found = leaks(sinks, probe["values"])
    text = probe_text(probe)
    classes = {name: taxonomy_class(text, value) for name, value in probe["values"].items()}
    print("PROBE %s %s masked=%s classes=%s" % (path, probe["id"], "no" if found else "yes", classes))
    return found


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
@pytest.mark.parametrize("probe", [probe for probe in PROBES if probe["platform"] == "fortios"], ids=_ids)
def test_fortios_probe_through_mcp_config_read(probe, fortios_spec, env, tmp_path, monkeypatch):
    from netops_helper.history import store

    root = tmp_path / "config-history"
    monkeypatch.setenv("NETOPS_CONFIG_HISTORY_DIR", str(root))
    monkeypatch.setenv("NETOPS_HISTORY_DIR", str(tmp_path / "history"))
    monkeypatch.setattr(store, "_filesystem", lambda _: (1 << 30, 768 << 20))
    env["spec"]["command"] = "show"
    env["wire"].config += probe_text(probe)
    reply = _call(env, "config_read", {"target": "router-b", "platform": "fortios", "section": "all",
                                      "include_all": True, "redaction": "full"})
    assert not reply["isError"], reply
    page = reply["structuredContent"]["untrusted_device_output"]
    cached = [snapshot.text.page(0, snapshot.text.total)[0] for snapshot in configuration._SNAPSHOTS.values()]
    sinks = {"answer": json.dumps(reply, default=str).encode(), "cache": "\n".join(cached).encode(),
             "audit": (env["helper"] / "operations.jsonl").read_bytes()}
    sinks.update({"saved:" + path.name: path.read_bytes() for path in root.glob("*/*.json")})
    found = report("helper:config_read", probe, sinks)
    for fact in probe["keep"]:
        assert fact in page, (probe["id"], fact)
    if probe["secret"]:
        assert not found, (probe["id"], found)


@pytest.fixture()
def audit_log(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit, "_RECORDER", Recorder(path, "helper"))
    monkeypatch.setattr(engine, "record", audit.record)
    return path


# The Linux reads whose output a probe is: systemctl status (service_status) or journalctl -u (service_logs_recent).
SERVICE = "alert-relay.service"
LINUX_QUERIES = {"service_status": "systemctl --no-pager --full status " + SERVICE,
                 "service_logs_recent": "journalctl --no-pager -u " + SERVICE + " --since -1h"}


def _linux_query(probe):
    return "service_status" if probe["reference"].startswith("systemctl") else "service_logs_recent"


@pytest.mark.parametrize("probe", [probe for probe in PROBES if probe["platform"] == "linux"], ids=_ids)
def test_linux_probe_through_ssh_read(probe, monkeypatch, audit_log):
    output = probe_text(probe)
    query = _linux_query(probe)
    identity = Path(__file__).parent / "fixtures" / "identity" / "linux.txt"
    outputs = {READ_QUERIES["linux"]["version"].command: identity.read_text()} if identity.is_file() else {}
    outputs["uname -a"] = "Linux log-reader 6.12.0-test #1 SMP x86_64 GNU/Linux\n"
    outputs[LINUX_QUERIES[query]] = output
    commands = []

    def transport(auth, platform, command, **kwargs):
        assert platform == "linux"
        commands.append(command)
        return 0, outputs[command]

    # Only the SSH exec is replaced: the MCP ssh_read of the server, the engine read and its redaction are real.
    monkeypatch.setattr(engine, "_exec_read", transport)
    monkeypatch.setattr(engine, "_SSH_PAGE_CACHE", {})
    auth = replace(_target("linux", query), read_inventory={"services": (SERVICE,)})
    monkeypatch.setattr(server, "_auth", lambda *_: auth)
    result = asyncio.run(server.mcp.call_tool("ssh_read", {
        "target": auth.alias, "platform": "linux", "query": query, "parameters": {"service": SERVICE},
        "max_bytes": 48_000}))
    assert not result.is_error, result
    page = result.structured_content
    assert page["ok"], page
    # the probe went through the device command of its own query
    assert LINUX_QUERIES[query] in commands, commands
    text = page["untrusted_device_output"]
    cache = repr([entry[1:3] for entry in engine._SSH_PAGE_CACHE.values()]).encode()
    sinks = {"answer": json.dumps(page, ensure_ascii=False).encode(), "cache": cache,
             "audit": audit_log.read_bytes() if audit_log.exists() else b""}
    found = report("helper:ssh_read", probe, sinks)
    for fact in probe["keep"]:
        assert fact in text, (probe["id"], fact)
    if probe["secret"]:
        assert not found, (probe["id"], found)
