"""Secret value probes over the Admin outputs that show FortiOS configuration.

The FortiOS probes of netops-core/tests/fixtures/secret_value_probes.py (lines in the syntax of the FortiOS 7.6.8
CLI reference with invented values) run through the Admin snapshot redaction (fortios_redact.redact: the public text
and its marks, the input of every FortiOS plan) and end to end through the MCP preview over the real DeviceAccess,
whose SSH transport answers `show` from a simulated FortiGate holding all probes (the MCP answer, the audit file,
the state files, standard output and error). No form of a secret value may remain; the network facts of a probe
(``keep``) stay in the public text.
"""
from __future__ import annotations

from netops_admin import plugin_host
import contextlib
import json
from pathlib import Path
import runpy
import time
from types import SimpleNamespace

import pytest

from test_privacy_canaries import CanaryFortiOS, collected, forms, make_fortios_runtime

_PROBES = runpy.run_path(str(Path(__file__).resolve().parents[2] / "netops-core/tests/fixtures/secret_value_probes.py"))
FORTIOS = [probe for probe in _PROBES["PROBES"] if probe["platform"] == "fortios"]
probe_text = _PROBES["text"]
HEADER = "#config-version=FGT60F-7.6.8-FW-build3744-250101:opmode=0\n"


def _found(texts, probe):
    return sorted((name, where) for name, value in probe["values"].items() for where, text in texts.items()
                  if any(form in text for form in forms(value)))


@pytest.mark.parametrize("probe", FORTIOS, ids=lambda probe: probe["id"])
def test_fortios_probe_in_the_admin_snapshot(probe):
    from netops_core.plugins.ft.disclosure import fortios_redact

    public, marks, _ = fortios_redact.redact(HEADER + probe_text(probe), key=b"k" * 32,
                           configuration=plugin_host.host().configuration)
    found = _found({"public": str(public), "marks": repr(marks)}, probe)
    print("PROBE admin:snapshot %s masked=%s" % (probe["id"], "no" if found else "yes"))
    for fact in probe["keep"]:
        assert fact in public, (probe["id"], fact, str(public))
    if probe["secret"]:
        assert not found, (probe["id"], found, str(public))


class ProbeFortiOS(CanaryFortiOS):
    """A FortiGate whose configuration holds every FortiOS probe."""

    def snapshot(self):
        head, rest = super().snapshot().split("end\n", 1)
        return head + "end\n" + "".join(probe_text(probe) for probe in FORTIOS) + rest


def test_fortios_probes_reach_no_mcp_preview_audit_or_state(tmp_path, monkeypatch, capsys):
    from netops_admin import access as access_module, execute, mcp_server

    device = ProbeFortiOS()
    status = tmp_path / "inputs" / "export-status.json"
    status.parent.mkdir(parents=True, exist_ok=True)
    status.write_text(json.dumps({"updated_at": time.time(), "pending": 0,
                                  "audit_file": str(tmp_path / "audit" / "audit.jsonl")}))
    runtime = make_fortios_runtime(tmp_path, device, export_status=str(status))
    read_commands = []

    def opened(config_device):
        access = access_module.DeviceAccess(config_device)

        @contextlib.contextmanager
        def session(credential, address=None):
            yield SimpleNamespace(context=None, login=credential.login)

        def read(shell, command, seconds, **options):
            read_commands.append(command)
            if command == "get system console":
                answer = "output              : standard\n"
            elif command == "show":
                answer = device.snapshot()
            elif shell.login == "netops-check":
                answer = device.check_query(command)
            else:
                answer = device.query(command)
            return SimpleNamespace(rc=0, stdout=answer.encode(), stderr=b"", continuation=False, context=None)

        access._fortinet = session
        access._fortinet_read = read
        return access

    from netops_core import vault
    store = vault.Vault("/nonexistent/vault.json", (
        vault.Credential("rw", "password", "probe-rw-password-only", login="netops-rw"),
        vault.Credential("ro", "password", "probe-ro-password-only", login="netops-check"),
    ))
    monkeypatch.setattr(vault, "load", lambda path, *, names: store)
    runtime.access_factory = execute._keyed(opened, runtime.store)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    public = runtime.access_factory(runtime.config.devices["lab"]).snapshot()
    reply = mcp_server.admin_preview(device="lab", table="firewall address", key="probe-host", op="create",
                                     changes={"subnet": "192.0.2.31/32", "comment": "probe host"},
                                     request_id="probe-preview-1", reason="secret value probes",
                                     user_request="preview the probe host")
    assert reply["result"] == "ready", reply
    assert "show" in read_commands
    printed = capsys.readouterr()
    texts = collected(tmp_path, ("mcp", json.dumps(reply, default=str)), ("stdout", printed.out),
                      ("stderr", printed.err), ("public", str(public)))
    assert any(name.endswith("audit.jsonl") for name in texts)
    failures = []
    for probe in FORTIOS:
        found = _found(texts, probe)
        print("PROBE admin:mcp-preview %s masked=%s" % (probe["id"], "no" if found else "yes"))
        if probe["secret"] and found:
            failures.append((probe["id"], found))
        failures.extend((probe["id"], "missing " + fact) for fact in probe["keep"] if fact not in public)
    assert not failures, failures
