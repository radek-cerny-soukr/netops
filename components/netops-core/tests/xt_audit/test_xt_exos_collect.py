"""The Switch Engine (EXOS) steps of the Auditor's SSH collector in the audit layer of the Extreme plugin.

A fake transport replays real relations: the anonymised show configuration dumps of the fixtures (the Switch Engine
33.7.1.6-patch1-32 dumps of a 5320-48T-8XE and a 4220-12P-4X, the X440-G2, X435-8P-4S and EXOS-VM dumps) with the
show version and show switch answers of the same switches, the readbacks of the audit intent and the read-only
account's refusal. Everything else runs as in the product: the Auditor's collection (``collect.collect_ssh`` with the
operator's audit intent), the evaluation of the whole catalogue with the live audit context, the completeness check
(``collect.missing_sections``) and the Admin's snapshot (``DeviceAccess.snapshot``, which calls the same
Core collector and maps its error to ``AccessError``). The sent commands and their order, the snapshot,
its metadata and sections, the channel events, the findings and every refusal (empty answer, exit status, invalid
UTF-8, transport error) must equal the values measured on the base commit before the split (``EXPECTED``, the JSON
file beside this test, computed by the same functions).

The moved names no longer import from the Auditor's collector, the registry gives the plugin module that holds them,
a process that imports only the Admin's access module loads no Auditor, and the removal
gate fails an original that defines or imports a moved name again.
"""

from __future__ import annotations

import ast
import base64
import dataclasses
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
from subprocess import CompletedProcess, TimeoutExpired
import sys
from types import SimpleNamespace

import pytest

from netops_core import registry
from netops_core.api import Family

TESTS = Path(__file__).resolve().parents[1]
COMPONENTS = TESTS.parents[1]
REPOSITORY = COMPONENTS.parent
AUDITOR = COMPONENTS / "netops-auditor/tests/fixtures"
GOLDEN = COMPONENTS / "netops-admin/tests/golden/exos/33.7.1.6-patch1-11"
HELPER = COMPONENTS / "netops-helper/tests/fixtures/real/exos"
SWITCH_ENGINE = HELPER / "switch-engine_33.7.1.6-patch1-32"
READ_ONLY = AUDITOR / "exos-taxonomy/x440-read-only"
EXPECTED = json.loads(Path(__file__).with_name("exos_collect_expected.json").read_text(encoding="utf-8"))

PLUGIN = "netops_core.plugins.xt.audit.exos_collect"
# The symbols of the split (manifest 1025-p-xt-c1, collect -> exos_collect).
MOVED = ("EXOS_ERROR", "EXOS_MODEL", "_EXOS_TERMINAL_MODULES", "_exos_metadata", "_exos_readbacks",
         "_exos_statements", "exos_config", "exos_readback", "l1_exos")
ORIGINAL = "components/netops-auditor/src/netops_auditor/collect.py"
TARGET = "components/netops-core/src/netops_core/plugins/xt/audit/exos_collect.py"

TENANT = "tenant-a"
DEVICE = "switch-example"
HOST = "198.51.100.10"
LOGIN = "audit-ro"


def _host_key():
    """A public ed25519 host key made at run time (the SSH wire form of 32 derived bytes) and its OpenSSH SHA-256
    fingerprint, so the source holds no key literal."""
    blob = b"".join(len(part).to_bytes(4, "big") + part
                    for part in (b"ssh-ed25519", hashlib.sha256(DEVICE.encode("ascii")).digest()))
    return (base64.b64encode(blob).decode("ascii"),
            "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("="))


KEY_BLOB, KEY_PIN = _host_key()
SHOW, VERSION, SWITCH = "show configuration", "show version", "show switch"
COMPARE = "show configuration difference primary context 256 | count"
POLICY = {"vlan_tags": [[1, 100]], "description_glob": "uplink*",
          "port_vlans": {"1": {"tagged": [], "untagged": ["Default"]}, "8": {"tagged": ["v10"], "untagged": []}}}


def _interactive(path):
    """An interactive capture without its paging notice (an ssh exec read has none)."""
    return path.read_bytes().split(b"\n", 1)[1]


def _rule_fixture(rule, case):
    return (AUDITOR / "rules" / rule / (case + ".conf")).read_bytes()


def _counted(diff):
    return diff + b"Total lines: %d\n" % len(diff.decode().splitlines())


def _changed(data, old, new):
    changed = data.replace(old, new, 1)
    assert changed != data, old
    return changed


def _cases():
    """Case -> (answers by command, audit intent). An answer is bytes, None (timeout) or (exit status, out, err)."""
    se_5320 = (AUDITOR / "exos-switch-engine/5320-48T-8XE__show-configuration.conf").read_bytes()
    se_4220 = (AUDITOR / "exos-switch-engine/4220-12P-4X__show-configuration.conf").read_bytes()
    se_5320_answers = {VERSION: (SWITCH_ENGINE / "5320-version.out").read_bytes(),
                       SWITCH: (SWITCH_ENGINE / "5320-switch.out").read_bytes()}
    x440 = GOLDEN / "X440G2-12p-10G4"
    x435 = GOLDEN / "X435-8P-4S"
    vm = HELPER / "exosvm_33.6.1.14"
    vm_dump = _interactive(HELPER / "switch-config-20261118/vm-running.out")
    saved = "exos.mgmt.unsaved-configuration"
    denied = (READ_ONLY / "configuration-denied.txt").read_bytes()
    vpex = b"# Module vpex configuration.\n"
    vlan = b"# Module vlan configuration.\n"
    return {
        "switch-engine-5320": ({SHOW: se_5320, **se_5320_answers}, {}),
        "switch-engine-4220": ({SHOW: se_4220, VERSION: (SWITCH_ENGINE / "4220-version.out").read_bytes(),
                                SWITCH: (SWITCH_ENGINE / "4220-switch.out").read_bytes()}, {}),
        "x440-g2": ({SHOW: _interactive(x440 / "show-configuration/X440-G2-12p-10G4__normal-redacted-secrets.conf"),
                     VERSION: (x440 / "show-version/X440-G2-12p-10G4__normal.conf").read_bytes(),
                     SWITCH: (HELPER / "x440g2-12p-10g4_33.7.1.6/switch.txt").read_bytes()}, {}),
        # the saved comparison of the audit intent (exos_readback.saved_diff)
        "exos-vm-compare-saved": ({SHOW: vm_dump, VERSION: (vm / "version.txt").read_bytes(),
                                   SWITCH: _rule_fixture(saved, "negative"),
                                   COMPARE: _counted(_rule_fixture(saved, "positive"))}, {"compare_saved": True}),
        # the PoE readback of the audit intent (exos_readback.poe_admin_state)
        "x435-poe": ({SHOW: _interactive(x435 / "show-configuration/X435-8P-4S__normal-redacted-secrets.conf"),
                      VERSION: (x435 / "show-version/X435-8P-4S__normal.conf").read_bytes(),
                      SWITCH: (HELPER / "x435-8p-4s_33.7.1.6/switch.txt").read_bytes(),
                      "show inline-power info detail ports 8": _rule_fixture("exos.ports.poe-admin-state", "positive")},
                     {"ports": {"8": {"poe_enabled": True, "role": "edge"}}}),
        # the version names the model: the model step is left out
        "model-in-version": ({SHOW: vm_dump, VERSION: (vm / "version.txt").read_bytes() + b"\nSystem Type: EXOS-VM\n"},
                             {}),
        "switch-engine-unmeasured-model": (
            {SHOW: se_5320, VERSION: se_5320_answers[VERSION],
             SWITCH: _changed(se_5320_answers[SWITCH], b"5320-48T-8XE-SwitchEngine", b"5420F-48P-4XE-SwitchEngine")},
            {}),
        "switch-engine-cut": ({SHOW: se_5320.split(vpex, 1)[0], **se_5320_answers}, {}),
        "switch-engine-pager": ({SHOW: _changed(se_5320, vpex, b"--More--\n" + vpex), **se_5320_answers}, {}),
        "switch-engine-error-line": ({SHOW: _changed(se_5320, vlan, vlan + b"Error: synthetic refusal\n"),
                                      **se_5320_answers}, {}),
        "version-timeout": ({SHOW: se_5320, VERSION: None, SWITCH: se_5320_answers[SWITCH]}, {}),
        # the read-only account: the snapshot is refused (exit status 254), the readbacks of the intent still run
        "read-only-readbacks": (
            {SHOW: (254, denied, b"Authorized users only.\n"), SWITCH: _rule_fixture(saved, "negative"),
             COMPARE: _counted(_rule_fixture(saved, "positive")),
             "show inline-power info detail ports 5": (READ_ONLY / "poe-port.txt").read_bytes()},
            {"compare_saved": True, "ports": {"5": {"poe_enabled": True, "role": "edge"}}}),
        "read-only-without-intent": ({SHOW: (254, denied, b"Authorized users only.\n")}, {}),
        # refusals of the snapshot read
        "empty-answer": ({SHOW: b"", **se_5320_answers}, {}),
        "exit-status": ({SHOW: (1, se_5320, b""), **se_5320_answers}, {}),
        "invalid-utf8": ({SHOW: _changed(se_5320, vlan, vlan + b"configure snmp sysName \"\xff\xfe\"\n"),
                          **se_5320_answers}, {}),
        "transport-error": ({SHOW: None, **se_5320_answers}, {}),
    }


ADMIN_CASES = ("switch-engine-5320", "x440-g2", "switch-engine-cut", "read-only-without-intent", "empty-answer",
               "exit-status", "invalid-utf8", "transport-error")


class _Credential:
    kind = "ssh-key"
    login = LOGIN

    def use(self):
        return "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nEXOS-COLLECT\n-----END " + "OPENSSH PRIVATE KEY-----\n"


class _Transport:
    """The OpenSSH exec channel and the host key scan of the collection, replaying the answers (no process runs)."""

    def __init__(self, answers):
        self.answers = answers
        self.commands = []

    def scan(self, command, **kwargs):
        return CompletedProcess(command, 0, f"{HOST} ssh-ed25519 {KEY_BLOB}\n".encode(), b"")

    def run(self, command, **kwargs):
        self.commands.append(command[-1])
        answer = self.answers.get(command[-1], b"")
        if answer is None:
            raise TimeoutExpired(command, kwargs.get("timeout") or 1)
        rc, stdout, stderr = answer if isinstance(answer, tuple) else (0, answer, b"")
        return CompletedProcess(command, rc, stdout, stderr)

    def install(self, monkeypatch):
        """For a caller that passes no run= or keyscan= (the Admin): the Core transport functions replay."""
        from netops_core import hostkey, ssh

        scan, run_command = hostkey.scan, ssh.run_command
        monkeypatch.setattr(hostkey, "scan", lambda *a, **kw: scan(*a, **dict(kw, run=self.scan)))
        monkeypatch.setattr(ssh, "run_command", lambda *a, **kw: run_command(*a, **dict(kw, run=self.run)))


def _readback_sessions(monkeypatch):
    """The shared session of the readbacks without a local control socket (the commands use the replayed channel)."""
    from netops_core import ssh

    class Session:
        def options(self, *_):
            return []

    @contextmanager
    def command_session(**_):
        yield Session()

    monkeypatch.setattr(ssh, "command_session", command_session)


def _plain(value):
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {field.name: _plain(getattr(value, field.name)) for field in dataclasses.fields(value)}
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = [_plain(item) for item in value]
        return sorted(items, key=repr) if isinstance(value, (set, frozenset)) else items
    return value


def _digest(value):
    data = json.dumps(_plain(value), sort_keys=True, ensure_ascii=True, separators=(",", ":"), default=str).encode()
    return hashlib.sha256(data).hexdigest()[:24]


def _error(error):
    return [f"{type(error).__module__}.{type(error).__qualname__}", str(error)]


def _still_clock(monkeypatch):
    """The collection deadline on a clock that stands still: the time left that a timeout prints is the configured
    limit (Auditor 120 s, Admin 180 s), whatever the speed of the run."""
    from netops_core import ssh_collection

    monkeypatch.setattr(ssh_collection, "time", SimpleNamespace(monotonic=lambda: 1000.0))


def _events(events):
    return [[event.device, event.channel, event.request, event.outcome, event.response_sha256, event.response_bytes]
            for event in events]


def _snapshot(snapshot):
    metadata = snapshot.metadata
    identity = metadata.identity
    tree = metadata.tree
    return {
        "device": snapshot.device, "platform": snapshot.platform, "channel": snapshot.channel,
        "source": snapshot.source, "sha256": snapshot.sha256, "size_bytes": snapshot.size_bytes,
        "profile": snapshot.profile, "text": _digest(snapshot.text),
        "inventory_platform": metadata.inventory_platform, "complete": metadata.complete,
        "integrity_reason": metadata.integrity_reason,
        "identity": None if identity is None else [identity.os, identity.model, identity.version,
                                                    None if identity.build is None else str(identity.build)],
        "sections": {name: [item.state, item.reason] for name, item in sorted(metadata.sections.items())},
        "auxiliary": _digest(metadata.auxiliary),
        "modules": None if tree is None else list(tree.modules),
    }


def _evaluate(snapshot, intent):
    from netops_auditor import engine, platforms

    rules = tuple(engine.load_catalog("exos"))
    context = platforms.AuditContext(intent, snapshot.metadata, True, POLICY)
    findings, states = engine.evaluate(snapshot.metadata.tree, TENANT, DEVICE, rules, POLICY, context=context)
    counts = {}
    for state, _reason in states.values():
        counts[state] = counts.get(state, 0) + 1
    return {"findings": sorted({finding.rule_id for finding in findings}), "finding_count": len(findings),
            "finding_digest": _digest(sorted((finding.as_dict() for finding in findings), key=repr)),
            "states": dict(sorted(counts.items())), "state_digest": _digest(states)}


def observe_auditor(case, monkeypatch):
    """Collect one case through the Auditor with the fake transport and evaluate the whole catalogue."""
    from netops_auditor import collect

    answers, intent = _cases()[case]
    transport = _Transport(answers)
    _readback_sessions(monkeypatch)
    _still_clock(monkeypatch)
    try:
        snapshot, events = collect.collect_ssh(
            DEVICE, "exos", HOST, 22, _Credential(), KEY_PIN, run=transport.run, keyscan=transport.scan,
            inventory_platform="exos", exos_intent=intent)
    except collect.CollectError as error:
        return {"commands": transport.commands, "error": _error(error), "events": _events(error.events)}
    result = {"commands": transport.commands, "snapshot": _snapshot(snapshot), "events": _events(events)}
    if snapshot.metadata.tree is not None:
        result["audit"] = _evaluate(snapshot, intent)
    return result


def observe_admin(case, monkeypatch):
    """The Admin's snapshot of one case: DeviceAccess.snapshot of an EXOS device over the same fake transport."""
    answers, _intent = _cases()[case]
    return admin_snapshot(answers, monkeypatch)


def admin_snapshot(answers, monkeypatch):
    from netops_admin import access
    from netops_admin.errors import Rejected

    transport = _Transport(answers)
    device = SimpleNamespace(name=DEVICE, platform="exos", address=HOST, port=22, host_key_fingerprint=KEY_PIN,
                             legacy_ssh=None, host_key=None)
    reader = object.__new__(access.DeviceAccess)  # the credentials are given here instead of a vault
    reader.device, reader.credential = device, _Credential()
    try:
        with monkeypatch.context() as patch:
            transport.install(patch)
            _readback_sessions(patch)
            _still_clock(patch)
            text = reader.snapshot()
    except (access.AccessError, Rejected) as error:
        return {"commands": transport.commands, "error": _error(error)}
    return {"commands": transport.commands, "text": _digest(text), "size": len(text)}


def observe_sections():
    """The completeness check of the Auditor for Switch Engine (EXOS): a real dump and an unreadable text."""
    from netops_auditor import collect

    dump = (AUDITOR / "exos-switch-engine/5320-48T-8XE__show-configuration.conf").read_text(encoding="utf-8")
    result = {}
    for name, text in (("switch-engine-5320", dump), ("unterminated-quote", 'configure snmp sysName "open\n')):
        try:
            result[name] = list(collect.missing_sections(text, ("vlan", "aaa", "snmp", "not-a-module"), "exos"))
        except collect.CollectError as error:
            result[name] = _error(error)
    return result


@pytest.mark.parametrize("case", sorted(EXPECTED["auditor"]))
def test_auditor_collection_keeps_the_results(case, monkeypatch):
    assert sorted(EXPECTED["auditor"]) == sorted(_cases())
    assert observe_auditor(case, monkeypatch) == EXPECTED["auditor"][case]


@pytest.mark.parametrize("case", ADMIN_CASES)
def test_admin_snapshot_keeps_the_results(case, monkeypatch):
    found = observe_admin(case, monkeypatch)
    assert found == EXPECTED["admin"][case]
    if case == "switch-engine-cut":
        assert found["error"][0] == "netops_admin.errors.SnapshotRejected"
    elif "error" in found:
        assert found["error"][0] == "netops_admin.access.AccessError"
        assert found["error"][1].startswith("snapshot collection failed: ")


RECORDED = ("switch-engine-5320", "switch-engine-4220", "x440-g2", "x435-poe", "exos-vm-compare-saved")


def _stack(answers):
    """The recorded X440-G2 as a stack: the System Type with (Stack) of the command reference (derived)."""
    return {**answers, SWITCH: _changed(answers[SWITCH], b"X440G2-12p-10G4", b"X440G2-12p-10G4 (Stack)")}


@pytest.mark.parametrize("case", (*RECORDED, "stack"))
def test_the_admin_takes_a_recorded_dump_only_whole(case, monkeypatch):
    """The dump of every recorded model passes; cut before any of its modules, or in the middle, it is refused."""
    answers = _stack(_cases()["x440-g2"][0]) if case == "stack" else _cases()[case][0]
    dump = answers[SHOW]
    assert "text" in admin_snapshot(answers, monkeypatch)
    ends = [match.start() for match in re.finditer(rb"^# Module ", dump, re.M)][1:]
    assert len(ends) > 3
    for end in (*ends, len(dump) // 2):
        found = admin_snapshot({**answers, SHOW: dump[:end]}, monkeypatch)
        assert found["error"][0] == "netops_admin.errors.SnapshotRejected", (end, found)


@pytest.mark.parametrize("case", ["switch-engine-pager", "switch-engine-error-line", "version-timeout"])
def test_the_admin_refuses_what_the_auditor_takes_as_incomplete(case, monkeypatch):
    assert observe_admin(case, monkeypatch)["error"][0] == "netops_admin.errors.SnapshotRejected"


def test_the_admin_takes_a_model_without_a_known_end(monkeypatch):
    """The Auditor proves no end for this model; the Admin reads its dump and the checks that need no model stay."""
    answers = _cases()["switch-engine-unmeasured-model"][0]
    dump = answers[SHOW]
    assert "text" in admin_snapshot(answers, monkeypatch)
    for damaged in (dump[:-1], dump[:len(dump) // 2 + 5], dump + b"--More--\n", dump + b"Error: internal failure\n"):
        found = admin_snapshot({**answers, SHOW: damaged}, monkeypatch)
        assert found["error"][0] == "netops_admin.errors.SnapshotRejected"


def test_an_unparsable_dump_is_a_truncated_snapshot(monkeypatch):
    """A dump that the EXOS parser rejects (the real 5320 dump with one quoted value left open, as when a read ends
    inside a quoted name) is kept as a snapshot that is not complete: the metadata of the plugin answers the
    ParseError of l1_exos with integrity_reason "truncated", no tree, no proven module and no readback."""
    from netops_auditor import collect
    from netops_core.plugins.xt.audit import l1_exos

    answers, _intent = _cases()["switch-engine-5320"]
    vlan = b"# Module vlan configuration.\n"
    dump = _changed(answers[SHOW], vlan, vlan + b'configure snmp sysName "open\n')
    with pytest.raises(l1_exos.ParseError, match="unterminated quoted value"):
        l1_exos.parse(dump.decode("utf-8"))
    transport = _Transport({**answers, SHOW: dump})
    _readback_sessions(monkeypatch)
    _still_clock(monkeypatch)
    snapshot, events = collect.collect_ssh(
        DEVICE, "exos", HOST, 22, _Credential(), KEY_PIN, run=transport.run, keyscan=transport.scan,
        inventory_platform="exos", exos_intent={"compare_saved": True})
    metadata = snapshot.metadata
    assert (metadata.complete, metadata.integrity_reason, metadata.tree) == (False, "truncated", None)
    # only the version and model answers are visible; no module is proven and the saved comparison is not read
    assert sorted(metadata.sections) == ["model", "version"] and metadata.auxiliary == {} and metadata.identity is None
    assert transport.commands == [SHOW, VERSION, SWITCH] and len(events) == 3
    assert snapshot.text.encode("utf-8") == dump and snapshot.sha256 == hashlib.sha256(dump).hexdigest()


def test_completeness_check_keeps_the_results():
    assert observe_sections() == EXPECTED["sections"]


@pytest.mark.parametrize("name", MOVED)
def test_moved_names_no_longer_import_from_the_collector(name):
    with pytest.raises(ImportError):
        exec(f"from netops_auditor.collect import {name}", {})


def test_the_collector_names_no_moved_name():
    """Review R3b-1 M1: no Name or Attribute node of the collector uses a moved name, not even as an attribute of the
    plugin module (exos_collect.exos_readback); the collector reaches a layer through the registry at call time. The
    registry keys in strings ("audit.exos_readback") are not names."""
    source = (REPOSITORY / ORIGINAL).read_text(encoding="utf-8")
    used = [(node.lineno, node.id if isinstance(node, ast.Name) else node.attr) for node in ast.walk(ast.parse(source))
            if isinstance(node, (ast.Name, ast.Attribute))]
    assert sorted(item for item in used if item[1] in MOVED) == []
    assert [line for line, name in used if name == "exos_collect"]


def test_the_registry_gives_the_plugin_module_with_the_moved_names():
    from netops_auditor import collect, plugin_host

    module = plugin_host.xt_layer("audit.exos_collect")
    assert module.__name__ == PLUGIN and module is registry.layer(Family.EXTREME, "audit.exos_collect")
    assert [name for name in MOVED if not hasattr(module, name)] == []
    assert module.exos_config is plugin_host.xt_layer("identity.exos_config")
    assert module.exos_readback is plugin_host.xt_layer("audit.exos_readback")
    assert module.l1_exos is plugin_host.xt_layer("audit.l1_exos")
    assert collect.exos_collect is module
    assert collect.SSH_STEPS["exos"] is module.SSH_STEPS
    assert collect.SECTION_HEADERS["exos"] == module.SECTION_HEADER == ("# Module ", " configuration.")


def test_a_process_of_the_admin_loads_no_auditor():
    """The Admin collects through Core (ssh_collection) with the steps of the plugin layer: importing the access and
    the audit gate modules loads neither the Auditor nor the Helper, and both roles run one collector."""
    program = (
        "import json, sys\n"
        "from netops_admin import access, audit_gate\n"
        "roles = sorted(name for name in sys.modules if name.startswith(('netops_auditor', 'netops_helper')))\n"
        "from netops_auditor import collect, management, plugin_host\n"
        "from netops_core.host import AuditorHost, missing_members\n"
        "print(json.dumps({'roles': roles, 'layers': {k: v.__name__ for k, v in access.COLLECT_LAYERS.items()},\n"
        "                  'missing': missing_members(AuditorHost, plugin_host.host()),\n"
        "                  'collector': access.ssh_collection is collect.ssh_collection,\n"
        "                  'coverage': type(audit_gate.MANAGEMENT) is type(management.MANAGEMENT)}))\n")
    sources = [str(REPOSITORY / "src")] + [str(path) for path in sorted(COMPONENTS.glob("netops-*/src"))]
    result = subprocess.run([sys.executable, "-B", "-c", program], capture_output=True, text=True, timeout=120,
                            env=dict(os.environ, PYTHONPATH=os.pathsep.join(sources)), cwd=TESTS)
    assert result.returncode == 0, result.stderr[-4000:]
    assert json.loads(result.stdout.splitlines()[-1]) == {
        "roles": [], "layers": {"exos": PLUGIN}, "missing": [], "collector": True, "coverage": True}


def test_the_refusal_of_a_platform_names_the_platforms_of_the_auditor():
    """An Admin device without collection steps gets the text of the Auditor's collector, in the same order."""
    from netops_admin import access
    from netops_auditor import collect
    from netops_core import ssh_collection

    assert ssh_collection.SSH_PLATFORMS == tuple(collect.SSH_STEPS)
    for platform in ("fabric_engine", "ruckus_zoneflex"):
        with pytest.raises(collect.CollectError) as auditor:
            collect.collect_ssh(DEVICE, platform, HOST, 22, _Credential(), KEY_PIN)
        reader = object.__new__(access.DeviceAccess)
        reader.device = SimpleNamespace(name=DEVICE, platform=platform, address=HOST, port=22, legacy_ssh=None,
                                        host_key_fingerprint=KEY_PIN, host_key=None)
        reader.credential = _Credential()
        with pytest.raises(access.AccessError) as admin:
            reader.snapshot()
        assert str(admin.value) == "snapshot collection failed: %s" % auditor.value


def _gates():
    spec = importlib.util.spec_from_file_location("core_check_gates_exos_collect", TESTS / "support/check_gates.py")
    gates = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gates)
    return gates


@pytest.mark.parametrize(("source", "message"), [
    ("from netops_core.plugins.xt.audit.exos_collect import EXOS_MODEL, _exos_metadata\n",
     "split symbols imported into the original: EXOS_MODEL, _exos_metadata"),
    ("def missing_sections(text):\n    from .plugin_host import xt_layer as l1_exos\n    return l1_exos\n",
     "split symbols imported into the original: l1_exos"),
    ('exos_readback = object()\n', "split symbols still defined in the original: exos_readback"),
    ("exos_collect = object()\n", None),
])
def test_the_removal_gate_checks_the_split(tmp_path, source, message):
    """Review R3a-0 N2 for this split: an original that defines or imports a moved name again keeps it in the role."""
    gates = _gates()
    entry = (ORIGINAL, TARGET, "1025-p-xt-c1")
    assert entry in gates.XT_READ and set(gates.XT_SPLITS[TARGET]) == set(MOVED)
    core = tmp_path / "components/netops-core"
    for path, text in ((tmp_path / gates.XT_PACKAGE, "FAMILY = 'xt'\n"), (core / "src/netops_core/__init__.py", ""),
                       (tmp_path / TARGET, "".join(f"{name} = 1\n" for name in MOVED)), (tmp_path / ORIGINAL, source)):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    errors, _pending = gates.xt_removal(core)
    label = f"rule 7: xt 1025-p-xt-c1 {ORIGINAL} -> {TARGET}"
    assert [error for error in errors if error.startswith(label)] == ([] if message is None
                                                                      else [f"{label}: {message}"])


def test_the_repository_split_is_done():
    gates = _gates()
    errors, pending = gates.xt_removal(TESTS.parent)
    assert errors == [] and (ORIGINAL, TARGET, "1025-p-xt-c1") in gates.XT_READ
    assert [entry for entry in pending if entry[2] == "1025-p-xt-c1"] == []


def test_empty_terminal_modules_still_have_their_headers():
    from netops_core.plugins.xt.audit import l1_exos

    dumps = {case: _cases()[case][0][SHOW] for case in RECORDED}
    dumps["x440-other"] = _interactive(HELPER / "switch-config-20261118/x440-running.out")
    modules = {}
    for case, dump in dumps.items():
        tree = l1_exos.parse(dump.decode("utf-8"))
        modules[case] = tree.modules
        last = tree.modules[-1]
        assert last in ("upm", "vpex", "vsm")
        assert not any(command.module == last for command in tree.commands), case
    assert modules["x440-other"] == modules["x440-g2"]
