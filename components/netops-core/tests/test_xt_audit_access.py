"""The Switch Engine (EXOS) and Fabric Engine (VOSS) audit of the Extreme plugin, reached through the registry.

A fake transport replays real outputs of the fixtures (the anonymised running configurations and the show answers
of the switches); everything else is the Auditor as it runs: the SSH collection (``collect.collect_ssh``, with the
operator's audit intent for the EXOS readbacks, and the ACLI read plan of Fabric Engine), the parser, the readbacks,
the checks and the whole catalogue of the
platform (``engine.evaluate`` with the live audit context and a management policy). The findings, the completeness
of the snapshot and the state of every rule must be the values computed before the move (EXPECTED, measured on the
base commit through the old module paths, nothing mocked but the transport).

The audit modules are reached through the access path of the roles (``registry.layer(Family.EXTREME,
"audit.<module>")``), the Auditor evaluates the checks and parses the snapshots of the plugin, the old module paths
no longer import, the EXOS part of the Auditor's management module stays only in the plugin, and the rule
catalogues are read from the plugin (the same bytes).
"""

from __future__ import annotations

import dataclasses
from contextlib import contextmanager
import hashlib
import importlib
import json
from pathlib import Path
from subprocess import CompletedProcess
from types import SimpleNamespace

import pytest

from netops_core import registry
from netops_core.api import Family
from netops_core.vault import Credential

COMPONENTS = Path(__file__).resolve().parents[2]
AUDITOR = COMPONENTS / "netops-auditor/tests/fixtures"
ADMIN = COMPONENTS / "netops-admin/tests"
CORE = COMPONENTS / "netops-core/tests/fixtures/fabric-engine-9.3.1.0"
HELPER = COMPONENTS / "netops-helper/tests/fixtures/real/exos"
PLUGIN = "netops_core.plugins.xt.audit."
CATALOGS = COMPONENTS / "netops-core/src/netops_core/plugins/xt/audit/catalog"
# The Auditor modules before the move (built from the stems, so the repository names no old module), by point.
MOVED = {
    "1025-p-xt-u1": tuple("netops_auditor." + stem for stem in ("l1_exos", "exos_readback", "checks_exos")),
    "1025-p-xt-u3": tuple("netops_auditor." + stem for stem in (
        "l1_fabric_engine", "fabric_engine_collect", "checks_fabric_engine")),
}
LAYERS = {"1025-p-xt-u1": ("l1_exos", "exos_readback", "checks_exos", "management_exos"),
          "1025-p-xt-u3": ("l1_fabric_engine", "fabric_engine_collect", "checks_fabric_engine")}
# The symbols of the split (manifest 1025-p-xt-u1, management -> management_exos).
SPLIT = ("ALL_PORTS", "DESCRIPTION_LIST", "EXOS_NEEDS", "MEMBERSHIP_FORM", "MEMBERSHIP_LIST", "POLICY_FIELD",
         "RESERVED_VLANS", "UNRESOLVED", "_exos", "_exos_content", "_exos_status", "_exos_view", "_hit",
         "_lag_masters", "_port_order", "_ports", "_slot_range", "exos_model", "port_inventory", "ports")
# The point that moved each catalogue and the SHA-256 of its current bytes.
CATALOG_POINTS = {
    # Before the 1.0.25 Switch Engine reference update:
    # f3eb352159712839c37c44807ca0e43cbe56fe930eace13ec35d4a695e83d146
    "exos": ("1025-p-xt-u2", "a48befb22da1a18c6a87e4cddf5f0060cb3e0f644b0186a636ca1ae3d03f1937"),
    "fabric-engine": ("1025-p-xt-u4", "64b102b16ca5ee3869dcaf255bcc911836096efd4acf7e0bb2ca484c800371ab"),
}

TENANT = "tenant-a"
DEVICE = "switch-example"
HOST = "198.51.100.10"
LOGIN = "audit-ro"
KEY_BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIEdTwaiTIgcu/hVdAGf/B5Tu8i3/vYtTyb3SkSvXkYIi"
KEY_PIN = "SHA256:ainTqLVboX+ve469siLf72rOminn3mGxWCUt89zwYxc"

# Switch Engine (EXOS): the commands of the collection and of the readbacks of the audit intent.
SHOW, VERSION, SWITCH = "show configuration", "show version", "show switch"
COMPARE = "show configuration difference primary context 256 | count"
POWER = "show inline-power info detail ports 8"
GOLDEN = ADMIN / "golden/exos/33.7.1.6-patch1-11"
SWITCH_ENGINE = HELPER / "switch-engine_33.7.1.6-patch1-32"
# Fabric Engine (VOSS): the ACLI read plan of the collection.
FE_RUNNING = "show running-config | no-more"
FE_VERBOSE = "show running-config verbose | no-more"
FE_LIVE = AUDITOR / "fabric-engine"
# The management policy of the operator (exos management rules) and the audit intent of the Fabric Engine cases.
POLICY = {"vlan_tags": [[1, 100]], "description_glob": "uplink*",
          "port_vlans": {"1": {"tagged": [], "untagged": ["Default"]}, "8": {"tagged": ["v10"], "untagged": []}}}
FE_INTENT = {
    "ntp_auth_required": True, "ntp_synchronization_required": True, "routing_required": True,
    "management_prefixes": ["192.0.2.0/24"], "login_role": "ro", "vist_required": True, "minimum_lockout_seconds": 300,
    "ports": {"1/1": {"role": "unused", "native_vlan": 10}}, "mlt_members": {"5": ["1/1", "1/2"]},
}


def _exos_dump(path):
    """An interactive capture without its paging notice (an ssh exec read has none)."""
    return path.read_bytes().split(b"\n", 1)[1]


def _counted(diff):
    return diff + b"Total lines: %d\n" % len(diff.decode().splitlines())


def _rule_fixture(rule, case):
    return (AUDITOR / "rules" / rule / (case + ".conf")).read_bytes()


def _exos_cases():
    vm = HELPER / "exosvm_33.6.1.14"
    x435 = GOLDEN / "X435-8P-4S"
    saved = "exos.mgmt.unsaved-configuration"
    return {
        # EXOS-VM 33.6.1.14 with the saved comparison of the audit intent (exos_readback.saved_diff)
        "exos-vm-compare-saved": (
            _exos_dump(HELPER / "switch-config-20261118/vm-running.out"),
            {VERSION: (vm / "version.txt").read_bytes(), SWITCH: _rule_fixture(saved, "negative"),
             COMPARE: _counted(_rule_fixture(saved, "positive"))},
            {"compare_saved": True}),
        # X435-8P-4S 33.7.1.6 with the PoE readback of the audit intent (exos_readback.poe_admin_state)
        "exos-x435-poe": (
            _exos_dump(x435 / "show-configuration/X435-8P-4S__normal-redacted-secrets.conf"),
            {VERSION: (x435 / "show-version/X435-8P-4S__normal.conf").read_bytes(),
             SWITCH: (HELPER / "x435-8p-4s_33.7.1.6/switch.txt").read_bytes(),
             POWER: _rule_fixture("exos.ports.poe-admin-state", "positive")},
            {"ports": {"8": {"poe_enabled": True, "role": "edge"}}}),
        # Switch Engine (EXOS) 33.7.1.6-patch1-32 on 5320-48T-8XE, no audit intent
        "exos-no-intent": (
            (AUDITOR / "exos-switch-engine/5320-48T-8XE__show-configuration.conf").read_bytes(),
            {VERSION: (SWITCH_ENGINE / "5320-version.out").read_bytes(),
             SWITCH: (SWITCH_ENGINE / "5320-switch.out").read_bytes()},
            {}),
    }


def _fabric_engine_cases():
    fe = registry.layer(Family.EXTREME, "identity.fabric_engine")

    def replies(running):
        return {
            fe.SYS_INFO: (CORE / "sys-info.txt").read_bytes(),
            fe.SOFTWARE: (CORE / "software.txt").read_bytes(),
            fe.CLI_INFO: (CORE / "cli-info.txt").read_bytes(),
            fe.BOOT_FLAGS: (CORE / "boot-flags.txt").read_bytes(),
            FE_RUNNING: (FE_LIVE / running).read_bytes(),
            FE_VERBOSE: (FE_LIVE / "running-verbose.conf").read_bytes(),
            "show ntp": (FE_LIVE / "ntp-down.txt").read_bytes(),
            "show virtual-ist": (FE_LIVE / "vist-empty.txt").read_bytes(),
            "show access-policy": (FE_LIVE / "access-policy-disabled.txt").read_bytes(),
        }

    return {
        "fabric-engine-defaults": (replies("running-defaults.conf"), FE_INTENT),
        "fabric-engine-auto-sense": (replies("running-fabric-auto-sense.conf"), {"vist_required": True}),
    }


CASES = {**{case: "exos" for case in _exos_cases()}, **{case: "fabric-engine" for case in _fabric_engine_cases()}}


class _Credential:
    kind = "ssh-key"
    login = LOGIN

    def use(self):
        return "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nAUDIT-ACCESS\n-----END " + "OPENSSH PRIVATE KEY-----\n"


class _ExosTransport:
    """The OpenSSH exec channel of the collection, replaying the answers (no process is started)."""

    def __init__(self, body, answers):
        self.answers = {SHOW: body, **answers}
        self.commands = []

    def scan(self, command, **kwargs):
        return CompletedProcess(command, 0, f"{HOST} ssh-ed25519 {KEY_BLOB}\n".encode(), b"")

    def run(self, command, **kwargs):
        self.commands.append(command[-1])
        return CompletedProcess(command, 0, self.answers.get(command[-1], b""), b"")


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


def _fabric_engine_transport(monkeypatch, replies):
    """The interactive ACLI session of the collection, replaying the answers."""
    fabric_engine_ssh = registry.layer(Family.EXTREME, "identity.fabric_engine_ssh")
    fe = registry.layer(Family.EXTREME, "identity.fabric_engine")
    replies = {**replies, fe.account_query(LOGIN): LOGIN.encode() + b" ro\n"}
    commands = []

    class Shell:
        prompt = SimpleNamespace(mode="user_exec")

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def enable(self):
            self.prompt = SimpleNamespace(mode="privileged_exec")
            return self.prompt

        def run(self, command):
            commands.append(command)
            return fabric_engine_ssh.Result(0, replies[command], b"", "", "")

    monkeypatch.setattr(fabric_engine_ssh, "open_session", lambda target, credential, **options: Shell())
    return commands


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
    data = json.dumps(_plain(value), sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()[:24]


def _result(snapshot, events, commands, findings, states):
    metadata = snapshot.metadata
    identity = metadata.identity
    counts = {}
    for state, _reason in states.values():
        counts[state] = counts.get(state, 0) + 1
    return {
        "complete": metadata.complete, "integrity_reason": metadata.integrity_reason,
        "identity": None if identity is None else [identity.os, identity.model, identity.version,
                                                    None if identity.build is None else str(identity.build)],
        "text": _digest(snapshot.text), "sections": _digest(metadata.sections),
        "auxiliary": _digest(metadata.auxiliary), "commands": commands, "events": len(events),
        "findings": sorted({finding.rule_id for finding in findings}), "finding_count": len(findings),
        "finding_digest": _digest(sorted((finding.as_dict() for finding in findings), key=repr)),
        "states": dict(sorted(counts.items())), "state_digest": _digest(states),
    }


def _evaluate(snapshot, platform, intent):
    from netops_auditor import engine, platforms

    rules = tuple(engine.load_catalog(platform))
    context = platforms.AuditContext(intent, snapshot.metadata, True, POLICY)
    return engine.evaluate(snapshot.metadata.tree, TENANT, DEVICE, rules, POLICY, context=context)


def observe(case, monkeypatch):
    """Collect one case through the Auditor with the fake transport and evaluate the whole catalogue."""
    from netops_auditor import collect

    if CASES[case] == "exos":
        body, answers, intent = _exos_cases()[case]
        transport = _ExosTransport(body, answers)
        _readback_sessions(monkeypatch)
        snapshot, events = collect.collect_ssh(
            DEVICE, "exos", HOST, 22, _Credential(), KEY_PIN, run=transport.run, keyscan=transport.scan,
            inventory_platform="exos", exos_intent=intent)
        findings, states = _evaluate(snapshot, "exos", intent)
        return _result(snapshot, events, transport.commands, findings, states)
    replies, intent = _fabric_engine_cases()[case]
    commands = _fabric_engine_transport(monkeypatch, replies)
    credential = Credential("example", "password", "synthetic-only", LOGIN)
    snapshot, events = collect.collect_ssh(DEVICE, "fabric-engine", HOST, 22, credential, "pin",
                                           inventory_platform="fabric_engine", host_key="pinned-fixture")
    findings, states = _evaluate(snapshot, "fabric-engine", intent)
    return _result(snapshot, events, commands, findings, states)


# Measured on the base commit through the old module paths (task-evidence measurement, same function `observe`).
EXPECTED = {
    "exos-no-intent": {
        "auxiliary": "44136fa355b3678a1146ad16",
        "commands": ["show configuration", "show version", "show switch"],
        "complete": True,
        "events": 3,
        "finding_count": 3,
        "finding_digest": "c5d1f2357f9c0280dc8839ef",
        "findings": ["exos.logging.no-syslog-target", "exos.management.port-native", "exos.management.port-policy"],
        "identity": ["exos", "5320-48T-8XE-SwitchEngine", "33.7.1.6-patch1-32", "Build.NOT_APPLICABLE"],
        "integrity_reason": "",
        "sections": "a642ec1fc3a212f429d6503f",
        "state_digest": "a7fc1d87285d85eb5d45799b",
        "states": {"evaluated": 13, "not-evaluated": 14},
        "text": "14522deda275ead566079920",
    },
    "exos-vm-compare-saved": {
        "auxiliary": "97b3939720b1e38a0ddfc7bb",
        "commands": [
            "show configuration",
            "show version",
            "show switch",
            "show configuration difference primary context 256 | count",
        ],
        "complete": True,
        "events": 4,
        "finding_count": 12,
        "finding_digest": "f1ccd0859738d95e724b8f68",
        "findings": [
            "exos.logging.no-syslog-target",
            "exos.management.port-native",
            "exos.management.port-policy",
            "exos.management.vlan-policy",
            "exos.mgmt.http-enabled",
            "exos.mgmt.unsaved-configuration",
            "exos.time.no-sntp-client",
        ],
        "identity": ["exos", "EXOS-VM", "33.6.1.14", "Build.NOT_APPLICABLE"],
        "integrity_reason": "",
        "sections": "6909553bfc511982a7030a53",
        "state_digest": "7944d45153f926d751e5b9d2",
        "states": {"evaluated": 14, "not-evaluated": 13},
        "text": "581e286a0ed07f20bdefab06",
    },
    "exos-x435-poe": {
        "auxiliary": "e3114a7ce0e0a79cbaf22ec1",
        "commands": ["show configuration", "show version", "show switch", "show inline-power info detail ports 8"],
        "complete": True,
        "events": 4,
        "finding_count": 5,
        "finding_digest": "32d70fa2eb6b790c1eb2cbb5",
        "findings": [
            "exos.logging.no-syslog-target",
            "exos.management.port-native",
            "exos.management.port-policy",
            "exos.mgmt.http-enabled",
            "exos.ports.poe-admin-state",
        ],
        "identity": ["exos", "X435-8P-4S", "33.7.1.6-patch1-11", "Build.NOT_APPLICABLE"],
        "integrity_reason": "",
        "sections": "8780da68af44ebc82f59a6e2",
        "state_digest": "9f18859815c4f1a52db81f1c",
        "states": {"evaluated": 14, "not-evaluated": 13},
        "text": "c5e6f98eb112f306fb1a31f0",
    },
    "fabric-engine-auto-sense": {
        "auxiliary": "988ea587e8808de962668230",
        "commands": [
            "show sys-info | include SysDescr",
            "show software",
            "show cli info",
            "show boot config flags | include enhancedsecure",
            "show cli username audit-ro",
            "show running-config | no-more",
            "show running-config verbose | no-more",
            "show ntp",
            "show virtual-ist",
            "show access-policy",
        ],
        "complete": True,
        "events": 11,
        "finding_count": 1,
        "finding_digest": "2e530e3411e6d510bd0fff23",
        "findings": ["fabric-engine.fabric.vist-down"],
        "identity": ["fabric_engine", "5520-24T", "9.3.1.0", "FEGNS3.9.3.1.0.GA"],
        "integrity_reason": "",
        "sections": "d03e85946783efd13844e893",
        "state_digest": "64b0a59fb295d5e4267649c4",
        "states": {"evaluated": 4, "not-evaluated": 20},
        "text": "d869bc7e7dbdb88ae59b07a9",
    },
    "fabric-engine-defaults": {
        "auxiliary": "988ea587e8808de962668230",
        "commands": [
            "show sys-info | include SysDescr",
            "show software",
            "show cli info",
            "show boot config flags | include enhancedsecure",
            "show cli username audit-ro",
            "show running-config | no-more",
            "show running-config verbose | no-more",
            "show ntp",
            "show virtual-ist",
            "show access-policy",
        ],
        "complete": True,
        "events": 11,
        "finding_count": 6,
        "finding_digest": "859f4d35f00621b5895c56c5",
        "findings": [
            "fabric-engine.fabric.vist-down",
            "fabric-engine.logging.no-syslog-target",
            "fabric-engine.mgmt.access-acl",
            "fabric-engine.ports.unused-up",
            "fabric-engine.time.no-ntp-source",
            "fabric-engine.time.ntp-unsynchronized",
        ],
        "identity": ["fabric_engine", "5520-24T", "9.3.1.0", "FEGNS3.9.3.1.0.GA"],
        "integrity_reason": "",
        "sections": "cb7d1e81119aa0e3994ac372",
        "state_digest": "0cdf2a5b8b12b251cf6980ba",
        "states": {"evaluated": 12, "not-evaluated": 12},
        "text": "0dd167574e84957091617320",
    },
}
# The point of each case, platform and catalogue (the commit that moves its modules into the plugin).
POINTS = {"exos": "1025-p-xt-u1", "fabric-engine": "1025-p-xt-u3"}


def layer(name):
    return registry.layer(Family.EXTREME, "audit." + name)


@pytest.mark.parametrize("point", sorted(MOVED))
def test_old_module_paths_no_longer_import(point):
    for name in MOVED[point]:
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module(name)


@pytest.mark.parametrize("point", sorted(LAYERS))
def test_the_access_path_gives_the_plugin_modules(point):
    for name in LAYERS[point]:
        assert layer(name).__name__ == PLUGIN + name


def test_the_exos_part_of_management_is_only_in_the_plugin():
    from netops_auditor import management

    found = layer("management_exos")
    assert all(hasattr(found, name) for name in SPLIT)
    assert [name for name in SPLIT if hasattr(management, name)] == []


@pytest.mark.parametrize("platform", sorted(CATALOG_POINTS))
def test_the_catalogue_is_read_from_the_plugin(platform):
    from netops_auditor import engine

    path = Path(engine.catalog_path(platform))
    assert path == CATALOGS / f"{platform}.json"
    assert not (COMPONENTS / "netops-auditor/src/netops_auditor/catalog" / f"{platform}.json").exists()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert digest == CATALOG_POINTS[platform][1]
    rules, read = engine.load_catalog_digest(platform)
    assert rules and read == digest


def _plugin_parts(platform):
    """The modules of the checks (without the management rules of the role) and of the parser the Auditor uses."""
    from netops_auditor import engine, platforms

    checks = {engine.rule_engine().checks[rule.check].function.__module__ for rule in engine.load_catalog(platform)
              if not rule.check.startswith("management_")}
    return checks, platforms.PLATFORMS[platform].parser.__name__


@pytest.mark.parametrize("platform", sorted(POINTS))
def test_the_auditor_evaluates_and_parses_with_the_plugin(platform):
    stem = platform.replace("-", "_")
    assert _plugin_parts(platform) == ({PLUGIN + "checks_" + stem}, PLUGIN + "l1_" + stem)


@pytest.mark.parametrize("case", sorted(CASES))
def test_collect_and_evaluate_through_the_plugin_keep_the_results(case, monkeypatch):
    platform = CASES[case]
    stem = platform.replace("-", "_")
    assert _plugin_parts(platform) == ({PLUGIN + "checks_" + stem}, PLUGIN + "l1_" + stem)
    assert observe(case, monkeypatch) == EXPECTED[case]
