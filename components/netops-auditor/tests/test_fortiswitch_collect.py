"""The FortiSwitch collection replayed through real OpenSSH-shaped processes.

A fake ``ssh`` client plays back the captured lab sessions under
``fixtures/fortiswitch`` byte for byte: every answer is the recorded terminal stream of the step
(echo with its wrap artefact, answer, closing prompt). The session, the classification, the
projection and the store are the product code; nothing of them is mocked. Read splits, pauses,
a stalled pager and the marker secrets are test additions applied to copies of captured answers
at run time (see PROVENANCE.md); files under ``derived/`` are marked derived fixtures.
"""
import hashlib
import json
import logging
import os
import sqlite3
import sys
from collections import Counter
from contextlib import closing

import pytest

from netops_auditor import collect, inventory, plugin_host
from netops_core.plugins.ft.audit import fortiswitch_audit as audit, l1_fortiswitch as l1
from netops_auditor import mcp_server, platforms
from netops_auditor.findings import Finding
from netops_auditor.store import Store
from test_channel_events_on_failure import HOST, KEY, KEY_BLOB, KEY_PIN, LOGIN, Credential
from test_fortiswitch_contract import extend_custom_command
from test_fortiswitch_contract import DERIVED, F60, F80, SN108, SN224, SN224B, session as captured
from test_fortiswitch_contract import F80_324, SN324, SN324B

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'

PUBLIC_KEY = "ssh-ed25519 " + KEY_BLOB
TENANT = "tenant-a"
FAKE = r"""
import os
import sys
import time
import tty
from pathlib import Path


def record(value):
    with open(LOG, "a") as log:
        log.write(value + "\n")


def write(data):
    while data:
        data = data[os.write(1, data):]


record(Path(sys.argv[0]).name)
if Path(sys.argv[0]).name == "ssh-keyscan":
    sys.exit(99)
assert "StrictHostKeyChecking=yes" in sys.argv
path = Path(next(arg.split("=", 1)[1] for arg in sys.argv if arg.startswith("UserKnownHostsFile=")))
assert path.read_text() == KEY_LINE + "\n"
tty.setraw(0)
write(b"login banner\r\n" + PROMPT)
line = b""
while True:
    byte = os.read(0, 1)
    if not byte:
        break
    line += byte
    if not line.endswith(b"\n"):
        continue
    command, line = line[:-1], b""
    if not command:
        # The session's prompt check: an empty line gives the same prompt again.
        write(b"\r\r\n" + PROMPT)
        continue
    record("command: " + command.decode("utf-8", "replace"))
    if command not in ANSWERS:
        record("unexpected input")
        sys.exit(3)
    for piece in ANSWERS[command]:
        if isinstance(piece, float):
            time.sleep(piece)
        elif piece is None:
            # The connection drops in the middle of the answer.
            sys.exit(0)
        else:
            write(piece)
"""


def _prompt(data):
    return data[data.rindex(b"\n") + 1:]


def fake_ssh(tmp_path, monkeypatch, answers, serial, *, pieces=None):
    """Install the fake client for one switch; ``pieces`` overrides the chunks of single steps."""
    log = tmp_path / "client.log"
    played = {step.command.encode(): (pieces or {}).get(step.section, [answers[step.section]])
              for step in audit.ssh_steps(serial) if step.section in answers}
    script = (f"#!{sys.executable}\nLOG = {str(log)!r}\nKEY_LINE = {f'{HOST} {PUBLIC_KEY}'!r}\n"
              f"PROMPT = {_prompt(answers[audit.STATUS])!r}\nANSWERS = {played!r}\n" + FAKE)
    for name in ("ssh", "ssh-keyscan"):
        client = tmp_path / name
        client.write_text(script)
        client.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    return lambda: log.read_text().splitlines()


def run(serial, known=()):
    return collect.collect_ssh("fsw-" + serial[-1], collect.PLATFORM_FORTISWITCH, HOST, 22, Credential(), KEY_PIN,
                               host_key=PUBLIC_KEY, fortilink=inventory.FortiLink("fgt", serial, tuple(known)))


def commands(serial, count=None):
    return ["ssh", *("command: " + step.command for step in audit.ssh_steps(serial)[:count])]


@pytest.fixture(scope="module")
def captured_collection(tmp_path_factory):
    """One fake-ssh collection per captured session, played once for the whole module.

    ``collected(directory, serial, known)`` returns the snapshot, the channel events and the lines the fake client
    logged. The tests that only read the result of an unmodified capture share it instead of replaying the session.
    """
    cache = {}

    def collected(directory, serial, known=()):
        key = (directory, serial, tuple(known))
        if key not in cache:
            with pytest.MonkeyPatch.context() as patch:
                log = fake_ssh(tmp_path_factory.mktemp("capture"), patch, captured(directory, serial), serial)
                snapshot, events = run(serial, known)
                cache[key] = (snapshot, events, log())
        return cache[key]

    return collected


REPLAYS = (
    (F60 / "good" / "ro", SN108, "$"), (F60 / "good" / "sa", SN108, "#"), (F60 / "good" / "ro-sa", SN108, "$"),
    (F60 / "bad" / "sa", SN108, "#"), (F60 / "bad" / "ro-sa", SN108, "$"),
    (F80 / "good" / "ro", SN224, "$"), (F80 / "good" / "sa", SN224, "#"), (F80 / "good" / "ro-sa", SN224, "$"),
    (F80 / "bad" / "sa", SN224B, "#"), (F80 / "bad" / "ro-sa", SN224B, "$"),
)


@pytest.mark.parametrize("directory,serial,marker", REPLAYS, ids=lambda value: str(value)[-22:])
def test_one_session_replays_the_fixed_steps_into_the_typed_projection(captured_collection, directory, serial,
                                                                       marker):
    answers = captured(directory, serial)
    assert set(answers) == set(audit.FAMILY)
    snapshot, events, log = captured_collection(directory, serial)
    # One client, the allowlisted commands in their order, no keystroke besides them (no pager
    # answer, no `execute`).
    assert log == commands(serial)
    assert not any("execute" in line for line in log)
    expected = l1.project(answers, serial)
    assert snapshot.text == expected.text() and snapshot.metadata.tree == expected
    assert snapshot.sha256 == hashlib.sha256(snapshot.text.encode()).hexdigest()
    assert (snapshot.platform, snapshot.channel, snapshot.size_bytes) == ("fortiswitch", "ssh", len(snapshot.text))
    assert snapshot.metadata.complete and snapshot.metadata.inventory_platform == "fortiswitch"
    steps = l1.steps(answers, serial)
    assert snapshot.metadata.sections == {section: answer.visibility for section, answer in steps.items()}
    assert {answer.prompt for answer in steps.values()} == {marker}
    # Each event hashes the projection part of its step, never the wire answer.
    assert [event.request for event in events] == [f"{LOGIN}@{HOST} {step.command}" for step in audit.ssh_steps(serial)]
    for step, event in zip(audit.ssh_steps(serial), events):
        part = l1.step_projection(expected, step.section).text().encode()
        assert (event.response_sha256, event.response_bytes) == (hashlib.sha256(part).hexdigest(), len(part))
        assert event.response_sha256 != hashlib.sha256(answers[step.section]).hexdigest()
        assert event.outcome == ("ok" if steps[step.section].complete else "failed")
    if directory.name == "ro-sa":
        for section in audit.OPERATIONAL:
            assert snapshot.metadata.visibility(section) == platforms.SectionVisibility(platforms.HIDDEN,
                                                                                        "permission-denied")


def test_two_switches_under_one_controller_are_two_identities(tmp_path, monkeypatch):
    results = {}
    for serial, other in ((SN224, SN224B), (SN224B, SN224)):
        answers = captured(F80 / "good" / "ro", serial)
        fake_ssh(tmp_path, monkeypatch, answers, serial)
        results[serial] = run(serial, (other,))
    first, second = results[SN224][0], results[SN224B][0]
    for snapshot in (first, second):
        switch, controller = snapshot.metadata.identity, snapshot.metadata.controller
        assert (switch.os, switch.model, switch.build) == ("fortiswitch", "FortiSwitch-224E-POE", "0107")
        assert (controller.os, controller.model, controller.build) == ("fortios", "FortiGate-80F", "0253")
    assert first.metadata.identity is not second.metadata.identity
    assert first.device != second.device and first.sha256 != second.sha256
    assert first.metadata.tree.fact("switch.serial") == SN224 and second.metadata.tree.fact("switch.serial") == SN224B
    # The inter-switch links are LLDP evidence only because the other serial is a known switch.
    assert first.metadata.tree.fact("ops.lldp")["port13"]["neighbor"] == "managed-switch"
    assert l1.port_role(first.metadata.tree, "port13") == "uplink"
    assert first.metadata.tree.fact("switch.firmware") == second.metadata.tree.fact("switch.firmware") == {
        "model": "FortiSwitch-224E-POE", "version": "8.0.2", "build": "0107"}


def test_both_builds_and_the_108e_without_poe(captured_collection):
    for directory, serial, model in ((F60 / "good" / "ro", SN108, "FortiSwitch-108E"),
                                     (F80 / "good" / "ro", SN224, "FortiSwitch-224E-POE")):
        tree = captured_collection(directory, serial)[0].metadata.tree
        release = (tree.fact("controller.model"), tree.fact("controller.version"), tree.fact("controller.build"))
        assert release in audit.PROVEN_PATHS and tree.fact("switch.firmware")["model"] == model
        ports = tree.fact("ports")
        if model == "FortiSwitch-108E":
            assert all(port["poe_capable"] is False and "poe_enabled" not in port for port in ports.values())
            assert not any(".poe_" in key for key in tree.gaps)
        else:
            # The 224E-POE has PoE on its copper ports; the uplink ports print poe-capable 0.
            assert any(port["poe_capable"] is True and "poe_enabled" in port for port in ports.values())
            assert all(("poe_enabled" in port) is port["poe_capable"] for port in ports.values())


@pytest.mark.parametrize("cut", (b"--More-- ", b"--More-- \r", b"--More-- \r   ", b"--Mo"))
def test_relay_split_across_reads_is_not_answered_and_completes(tmp_path, monkeypatch, cut):
    answers = captured(F80 / "good" / "ro", SN224)
    data = answers[audit.D_STATUS]
    split = data.index(b"--More-- ") + len(cut)
    # The erase arrives after a pause longer than the session's quiet interval.
    log = fake_ssh(tmp_path, monkeypatch, answers, SN224, pieces={audit.D_STATUS: [data[:split], 0.4, data[split:]]})
    snapshot, _events = run(SN224)
    assert log() == commands(SN224)
    assert snapshot.metadata.tree.fact("switch.firmware")["build"] == "0107"
    assert snapshot.text == l1.project(answers, SN224).text()


def test_a_real_pager_is_proven_by_the_idle_limit_and_ends_the_collection(tmp_path, monkeypatch):
    monkeypatch.setattr(plugin_host.host().collect, "SSH_IDLE_TIMEOUT_SECONDS", 1.0)
    answers = captured(F60 / "good" / "ro", SN108)
    record = answers[audit.MANAGED_SWITCH]
    paged = record[:record.index(b'            edit "port3"')] + b"--More-- "
    log = fake_ssh(tmp_path, monkeypatch, answers, SN108, pieces={audit.MANAGED_SWITCH: [paged]})
    snapshot, events = run(SN108)
    position = [step.section for step in audit.ssh_steps(SN108)].index(audit.MANAGED_SWITCH)
    assert log() == commands(SN108, position + 1)
    assert snapshot.metadata.visibility(audit.MANAGED_SWITCH).reason == "pager"
    assert not snapshot.metadata.complete
    tree = snapshot.metadata.tree
    assert tree.gap("ports") == "pager" and tree.gap("snmp.communities") == "pager"
    assert tree.gap("ops.lldp") == "not-collected" and tree.fact("controller.model") == "FortiGate-60F"
    assert len(events) == position + 1 and events[-1].outcome == "failed"


def test_unverified_identity_and_unmanaged_switch_create_no_snapshot(tmp_path, monkeypatch):
    answers = captured(F60 / "good" / "ro", SN108)
    status = answers[audit.STATUS]
    broken = status.replace(b"Version: FortiGate-60F v7.6.9,build3752", b"Version: unknown")
    log = fake_ssh(tmp_path, monkeypatch, {**answers, audit.STATUS: broken}, SN108)
    with pytest.raises(collect.CollectError, match="controller identity is unverified") as error:
        run(SN108)
    assert log() == commands(SN108, 1) and len(error.value.events) == 1
    empty = (DERIVED / "fg60f-7.6.9" / "managed_switch_empty_table.txt").read_bytes()
    log = fake_ssh(tmp_path, monkeypatch, {**answers, audit.MANAGED_SWITCH: empty}, SN108)
    tmp_path.joinpath("client.log").unlink()
    with pytest.raises(collect.CollectError, match="switch-not-managed") as error:
        run(SN108)
    assert log() == commands(SN108, 3) and [event.outcome for event in error.value.events] == ["ok", "ok", "ok"]


@pytest.mark.parametrize("ending,reason", (("stall", "timeout"), ("drop", "transport-error")))
def test_session_ending_in_the_identity_step_records_no_audit(tmp_path, monkeypatch, capsys, ending, reason):
    # Regression (fsw-integ review, finding 5): an exception in `get system status` skipped the identity
    # check, so the collection went on to a run without a verified controller.
    from netops_auditor import cli
    monkeypatch.setattr(plugin_host.host().collect, "SSH_IDLE_TIMEOUT_SECONDS", 1.0)
    answers = captured(F60 / "good" / "ro", SN108)
    status = answers[audit.STATUS]
    # The captured answer cut before its version line: the transport stalls there, or the connection drops.
    head = status[:status.index(b"Version: FortiGate-60F")]
    pieces = {audit.STATUS: [head] if ending == "stall" else [head, None]}
    log = fake_ssh(tmp_path, monkeypatch, answers, SN108, pieces=pieces)
    with pytest.raises(collect.CollectError, match=r"controller identity is unverified \(%s\)" % reason) as error:
        run(SN108)
    assert log() == commands(SN108, 1)
    assert [event.outcome for event in error.value.events] == ["failed"]
    # Through the CLI: an error exit, no report and no audit run in the store.
    _inventory(tmp_path, ("fsw-a", SN108, {}))
    tmp_path.joinpath("client.log").unlink()
    code, report, err = _collect_cli(tmp_path, capsys, "fsw-a",
                                     {"fortiswitch_uplink_ports": {SN108: {"ports": ["port1"], "complete": True}}})
    assert (code, report) == (cli.EXIT_ERROR, None) and "controller identity is unverified" in err, err
    assert log() == commands(SN108, 1)
    database = tmp_path / "audit.sqlite"
    if database.exists():
        with closing(sqlite3.connect(database)) as connection:
            assert connection.execute("SELECT count(*) FROM runs").fetchone() == (0,)


def test_collect_requires_the_fortilink_reference():
    with pytest.raises(collect.CollectError, match="FortiLink controller"):
        collect.collect_ssh("fsw", collect.PLATFORM_FORTISWITCH, HOST, 22, Credential(), KEY_PIN, host_key=PUBLIC_KEY)


# --- Marker secrets never leave the projection --------------------------------------------------

MARKERS = {
    b"<community-redacted>": b"CANARYcommunityQ7",
    b"ENC <enc-redacted>": b"ENC CANARYencQ7==",
}
BODY_SECRET = b"%0aconfig system admin%0a edit admin2%0a set password CANARYpasswordQ7%0a next%0a end%0a"


def _with_markers(answers):
    marked = {}
    for section, data in answers.items():
        for old, new in MARKERS.items():
            data = data.replace(old, new)
        if section == audit.CUSTOM_COMMAND:
            data = extend_custom_command(data, BODY_SECRET)
        marked[section] = data
    return marked


PUBLIC_COMMANDS = (
    "set secondary 203.0.113.54",
    "config system dns", "set primary 203.0.113.53", "set secondary 203.0.113.55",
    "set ip6-sec 2001:db8::53", "end",
    "config system admin", "edit admin3",
    f'set ssh-public-key1 "{PUBLIC_KEY}"',
    f'set ssh-pub "{PUBLIC_KEY}"',
    "set trusthost1 203.0.113.7 255.255.255.255",
    "set tr 203.0.113.7 255.255.255.255",
    "set ip6-tr 2001:db8::7/128",
    "set pas CANARYabbrQ7", "set psksecret CANARYpskQ7", "next", "end",
    "config system snmp user", "edit monitor",
    "set auth-proto sha256",
    "set auth-pr sha256",
    "set security-level auth-priv",
    "set sec auth-priv", "next", "end",
    "config switch stp instance", "edit 1",
    "set priority 32768",
    "set pri 32768", "next", "end",
    "config user ldap", "edit directory",
    "set secondary-se 203.0.113.56", "set tertiary-se 203.0.113.57", "next", "end",
    "config user radius", "edit primary",
    "set secondary-ser 203.0.113.8",
    "set tertiary-ser 203.0.113.9", "next", "end",
    "config user tacacs+", "edit primary",
    "set secondary-s 203.0.113.8",
    "set tertiary-s 203.0.113.9", "next", "end",
    "config switch macsec profile", "edit sample", "config mka-psk", "edit sample",
    "set mka-ckn 0022", "next", "end", "next", "end",
    "config system ntp", "set authentication enable", "set authen enable",
    "config ntpserver", "edit 1", "set key-i 21", "next", "end", "end",
    "config router isis", "edit 1", "config interface", "edit port1",
    "set pas enable", "set auth-keychain-h sample", "next", "end", "next", "end",
    "config router ospf", "config interface", "edit port2",
    "set pas enable", "next", "end", "end",
    "config example settings",
    "set secondary 203.0.113.10", "set tertiary 203.0.113.11", "set private enable",
    "set auth enable", "set mka enable", "end",
)


def _encoded_body(lines):
    # Quotes within the CLI body are escaped within FortiOS's outer quoted command attribute.
    return "%0a".join(lines).replace("\\", "\\\\").replace('"', r'\"').encode() + b"%0a"


@pytest.mark.parametrize("directory,serial", ((F60 / "bad" / "sa", SN108), (F80 / "bad" / "sa", SN224)))
def test_public_key_and_trusthost_stay_visible_while_credentials_are_masked(tmp_path, monkeypatch, directory, serial):
    answers = _with_markers(captured(directory, serial))
    answers[audit.CUSTOM_COMMAND] = extend_custom_command(answers[audit.CUSTOM_COMMAND], _encoded_body(PUBLIC_COMMANDS))
    fake_ssh(tmp_path, monkeypatch, answers, serial)
    snapshot, _ = run(serial)
    body = snapshot.metadata.tree.fact("controller.custom_command_bodies")["fswd1-cc"]
    expected = Counter(line for line in PUBLIC_COMMANDS if "CANARY" not in line)
    assert not expected - Counter(body.split("%0a"))
    for secret in ("CANARYabbrQ7", "CANARYpskQ7", "CANARYpasswordQ7", "CANARYcommunityQ7", "CANARYencQ7"):
        assert secret not in snapshot.text
    assert "set pas <masked>" in body and "set psksecret <masked>" in body


@pytest.mark.parametrize("table,field,abbreviation", (
    ("user radius", "secondary-secret", "secondary-sec"),
    ("example settings", "secondary-secret", "secondary-sec"),
    ("example settings", "private-key", "private-k"),
    ("user radius", "tertiary-secret", "tertiary-sec"),
    ("user tacacs+", "secondary-key", "secondary-k"),
    ("user tacacs+", "tertiary-key", "tertiary-k"),
    ("user local", "passwd", "p"),
    ("user ldap", "password", "pass"),
    ("user peer", "ldap-password", "ldap-p"),
    ("system certificate local", "private-key", "pri"),
    ("router ospf/interface", "authentication-key", "authentication-k"),
    ("router ospf/interface", "md5-key", "md5-k"),
    ("router ospf/vrf/interface/md5-keys", "key", "k"),
    ("router key-chain/key", "key-string", "key-s"),
    ("switch macsec profile/mka-psk", "mka-cak", "mka-ca"),
    ("router rip/interface", "auth-string", "auth-s"),
    ("router isis", "auth-password-area", "auth-password-a"),
    ("router isis", "auth-password-domain", "auth-password-d"),
    ("router isis/interface", "auth-password-hello", "auth-password-h"),
    ("system ntp/ntpserver", "key", "k"),
), ids=lambda value: value)
def test_fortiswitch_credential_fields_are_masked_during_collection(tmp_path, monkeypatch, table, field, abbreviation):
    answers = captured(F60 / "bad" / "sa", SN108)
    opening, closing = [], []
    for part in table.split("/"):
        opening.append(f"config {part}")
        closing.insert(0, "end")
        if part not in ("router ospf", "router rip", "system ntp"):
            opening.append("edit 1")
            closing.insert(0, "next")
    lines = [f"set {name} CANARY-VALUE" for name in (field, abbreviation)]
    if field == "private-key":
        lines = []
        for index, quote in enumerate(('"', "'"), start=1):
            other_quote = "'" if quote == '"' else '"'
            value = (f"{quote}{_PEM_BEGIN} PRIVATE KEY-----%0a{other_quote}CANARY-CONTINUATION%0a"
                     f"CANARY-LAST-LINE%0a-----END PRIVATE KEY-----%0a{quote}")
            lines.extend((f"set {field} {value}", f"set {abbreviation} {value}", f"set comments after-pem-{index}"))
    commands = _encoded_body((*opening, *lines, *closing))
    answers[audit.CUSTOM_COMMAND] = extend_custom_command(answers[audit.CUSTOM_COMMAND], commands)
    fake_ssh(tmp_path, monkeypatch, answers, SN108)
    snapshot, _ = run(SN108)
    body = snapshot.metadata.tree.fact("controller.custom_command_bodies")["fswd1-cc"]
    assert "CANARY" not in snapshot.text
    body_lines = body.split("%0a")
    for name in (field, abbreviation):
        assert body_lines.count(f"set {name} {l1.MASK}") == (2 if field == "private-key" else 1)
    if field == "private-key":
        assert {"set comments after-pem-1", "set comments after-pem-2"} <= set(body_lines)


SECRETS = ("CANARYcommunityQ7", "CANARYencQ7", "CANARYpasswordQ7", "auth-pwd *", '"*"')


def _strings(value):
    return json.dumps(value, sort_keys=True, default=str)


@pytest.mark.parametrize("directory,serial", ((F60 / "bad" / "sa", SN108), (F80 / "bad" / "sa", SN224)))
def test_marker_secrets_stay_out_of_snapshot_store_events_findings_logs_errors_and_mcp(
        tmp_path, monkeypatch, caplog, directory, serial):
    answers = _with_markers(captured(directory, serial))
    raw = b"".join(answers.values())
    assert b"CANARYcommunityQ7" in raw and b"CANARYpasswordQ7" in raw
    assert b"CANARYencQ7" in raw or b"set auth-pwd *" in raw
    caplog.set_level(logging.DEBUG)
    fake_ssh(tmp_path, monkeypatch, answers, serial)
    snapshot, events = run(serial)
    text = snapshot.text
    for secret in SECRETS:
        assert secret not in text
    # The network values stay as captured, next to the masked secrets.
    tree = snapshot.metadata.tree
    assert tree.fact("snmp.communities")[0]["name_present"] is True
    assert tree.fact("snmp.communities")[0]["hosts"] == [{"id": "1", "ip": "0.0.0.0 0.0.0.0"}]
    body = tree.fact("controller.custom_command_bodies")["fswd1-cc"]
    assert body.startswith("config switch interface%0a edit port") and "set password <masked>" in body
    assert "edit admin2%0a set password <masked>%0a next%0a end%0a" in body
    for value in ("0.0.0.0 0.0.0.0", "00:00:5e:00:53:", "DESIGNATED", "FORWARDING", "_default", "203.0.113.1 "):
        assert value in text
    # Findings carry evidence from the projection only; store, events and the MCP read back.
    findings = tuple(Finding("fortiswitch.scope.custom-command", 1, TENANT, snapshot.device, fact, "low", "fakt",
                             fact, 0, (("value", _strings(value)),))
                     for fact, value in tree.facts.items())
    database = tmp_path / "audit.sqlite"
    with Store(database) as store:
        run_id = store.record_run(TENANT, snapshot.device, snapshot.sha256, snapshot.source,
                                  "fortiswitch:1:" + "a" * 64, findings, events=events)
    with closing(sqlite3.connect(database)) as connection:
        dump = "\n".join(connection.iterdump())
    mcp_server.configure({mcp_server.STORE_VARIABLE: str(database), mcp_server.TENANT_VARIABLE: TENANT,
                          mcp_server.CATALOG_VARIABLE: "fortios"})
    listed = mcp_server.list_findings(snapshot.device)
    detail = mcp_server.finding_detail(snapshot.device, findings[0].fingerprint())
    status = mcp_server.audit_status(device=snapshot.device)
    summary = mcp_server.findings_summary(device=snapshot.device)
    try:
        compared = mcp_server.compare(snapshot.device, run_id, run_id)
    except Exception as refusal:  # an unevaluated run cannot be compared; the message is a surface too
        compared = str(refusal)
    assert "0.0.0.0 0.0.0.0" in dump and "0.0.0.0 0.0.0.0" in _strings(listed)
    for surface in (text, dump, _strings([event.__dict__ for event in events]), _strings(listed), _strings(detail),
                    _strings(status), _strings(summary), _strings(compared), caplog.text):
        for secret in SECRETS[:3]:
            assert secret not in surface
    # An error path: the collection refused after the identity step reports no secret either.
    answers[audit.STATUS] = answers[audit.STATUS].replace(b"Version: FortiGate-", b"Version: Unknown-")
    fake_ssh(tmp_path, monkeypatch, answers, serial)
    with pytest.raises(collect.CollectError) as error:
        run(serial)
    for secret in SECRETS[:3]:
        assert secret not in str(error.value) and secret not in _strings([e.__dict__ for e in error.value.events])


# --- inventory: FortiLink block, controller reference, inherited pin -----------------------------

def _inventory(tmp_path, *switches, controller=None):
    fortigate = {"name": "fgt", "platform": "fortios", "address": HOST, "port": 22, "role": "lab",
                 "credential": "fgt-audit", "host_key_fingerprint": KEY_PIN, "host_key": PUBLIC_KEY,
                 "legacy_ssh": None, "helper": None,
                 "auditor": {"channel": "ssh", "source": None, "required_sections": ["system status"],
                             "tls_fingerprint": None}}
    fortigate.update(controller or {})
    devices = [fortigate]
    for name, serial, extra in switches:
        devices.append({"name": name, "platform": "fortiswitch", "address": None, "port": None, "role": "lab",
                        "credential": "fsw-audit", "host_key_fingerprint": None, "legacy_ssh": None,
                        "helper": None,
                        "auditor": {"channel": "ssh", "source": None, "required_sections": [audit.MANAGED_SWITCH],
                                    "tls_fingerprint": None, "fortilink": {"controller": "fgt", "serial": serial}},
                        **extra})
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps({"version": 2, "devices": devices}))
    return path


def test_inventory_switch_inherits_the_controller_pin_and_keeps_its_own_identity(tmp_path):
    path = _inventory(tmp_path, ("fsw-a", SN224, {}), ("fsw-b", SN224B, {}))
    devices = inventory.load(path)
    record, section = inventory.resolved(devices, inventory.device(devices, "fsw-a"))
    assert (record.name, record.platform) == ("fsw-a", "fortiswitch")
    assert (record.address, record.port, record.host_key_fingerprint, record.host_key) == (HOST, 22, KEY_PIN, PUBLIC_KEY)
    assert section.fortilink == inventory.FortiLink("fgt", SN224, (SN224B,))
    assert inventory.device(devices, "fsw-a").address is None
    controller, plain = inventory.resolved(devices, inventory.device(devices, "fgt"))
    assert plain.fortilink is None and controller == inventory.device(devices, "fgt")


@pytest.mark.parametrize("switches,controller,message", (
    ((("fsw-a", SN224, {}), ("fsw-b", SN224, {})), None, "already the switch"),
    ((("fsw-a", "s000ssss00000003", {}),), None, "FortiSwitch serial"),
    ((("fsw-a", SN224, {"address": "192.0.2.7", "port": 22}),), None, "helper and address must be null"),
    ((("fsw-a", SN224, {"helper": {}}),), None, "helper and address must be null"),
    ((("fsw-a", SN224, {}),), {"host_key": None}, "must carry address, host_key_fingerprint and host_key"),
    ((("fsw-a", SN224, {}),), {"platform": "exos"}, "must name a fortios device"),
    ((("fsw-a", SN224, {"auditor": {"channel": "file", "source": "fsw.json", "required_sections": ["x"],
                                    "tls_fingerprint": None, "fortilink": {"controller": "fgt", "serial": SN224}},
                        "credential": None}),), None, "channel file is unavailable for this platform"),
))
def test_inventory_refuses_inconsistent_fortilink_records(tmp_path, switches, controller, message):
    path = _inventory(tmp_path, *switches, controller=controller)
    with pytest.raises(inventory.InventoryError, match=message):
        inventory.load(path)


def _vault(tmp_path):
    path = tmp_path / "vault.json"
    path.write_text(json.dumps({"version": 2, "credentials": {
        name: {"kind": "ssh-key", "login": LOGIN, "value": KEY} for name in ("fgt-audit", "fsw-audit")}}))
    os.chmod(path, 0o600)
    return path


def _collect_cli(tmp_path, capsys, device, policy):
    from netops_auditor import cli
    (tmp_path / "policy.json").write_text(json.dumps({"audit_intent": policy}))
    code = cli.main(["collect", "--inventory", str(tmp_path / "inventory.json"), "--vault", str(_vault(tmp_path)),
                     "--device", device, "--tenant", TENANT, "--store", str(tmp_path / "audit.sqlite"),
                     "--policy", str(tmp_path / "policy.json"), "--json"])
    output = capsys.readouterr()
    return code, json.loads(output.out) if output.out else None, output.err


UPLINKS = {SN108: ["port1"], SN224: ["port2", "port13", "port14", "port23"]}


@pytest.mark.parametrize("directory,serial,other", ((F60 / "bad" / "sa", SN108, None),
                                                    (F80 / "bad" / "sa", SN224, SN224B)))
def test_cli_collect_replays_one_switch_through_checks_store_and_mcp(tmp_path, monkeypatch, capsys, directory, serial,
                                                                     other):
    from netops_auditor import cli
    from netops_core import tested
    _inventory(tmp_path, ("fsw-a", serial, {}), *((("fsw-b", other, {}),) if other else ()))
    answers = captured(directory, serial)
    model, version, build = audit.release(audit.classify(audit.STATUS, answers[audit.STATUS], serial=serial).body)
    status_version = f"Version: {model} v{version},build"
    answers[audit.STATUS] = answers[audit.STATUS].replace(
        f"{status_version}{build}".encode(), f"{status_version}9999".encode(), 1)
    log = fake_ssh(tmp_path, monkeypatch, answers, serial)
    policy = {"fortiswitch_uplink_ports": {serial: {"ports": UPLINKS[serial], "complete": True}}}
    code, report, err = _collect_cli(tmp_path, capsys, "fsw-a", policy)
    assert code in (cli.EXIT_OK, cli.EXIT_INCOMPLETE), err
    assert (report["platform"], report["device"]) == ("fortiswitch", "fsw-a")
    keys = {(item["rule_id"], item["object_key"]) for item in report["findings"]}
    port = "port7" if serial == SN108 else "port10"
    assert {("fortiswitch.scope.custom-command", "custom-command/fswd1-cc"),
            ("fortiswitch.dhcp.trusted-access-port", "port/" + port),
            ("fortiswitch.mgmt.cleartext-access", "local-access/mgmt-allowaccess/http")} <= keys
    assert report["rule_status"]["fortiswitch.stp.guard-triggered"]["status"] == "evaluated"
    # The synthetic controller build is untested; the switch builds are tested.
    # The warning names the controller and goes to the result only.
    assert [(item["code"], item["target"], item["platform"]) for item in report["warnings"]] == [
        ("firmware_untested", "fgt", "fortios")]
    assert report["collection"]["channel"] == "ssh"
    # Same capture with the controller build listed as tested: no warning, the same findings and status.
    monkeypatch.setitem(tested.VERIFIED_FIRMWARE, "fortios", (*tested.VERIFIED_FIRMWARE["fortios"], f"{version} build9999"))
    code_again, again, err = _collect_cli(tmp_path, capsys, "fsw-a", policy)
    assert code_again == code, err
    assert log() == commands(serial) * 2
    assert "warnings" not in again
    for field in ("findings", "rule_status", "coverage", "summary", "snapshot_sha256"):
        assert _strings(again[field] if field != "findings" else [
            {k: v for k, v in item.items() if k != "state"} for item in again[field]]) == _strings(
            report[field] if field != "findings" else [
                {k: v for k, v in item.items() if k != "state"} for item in report[field]]), field
    # The MCP reader serves the stored runs for platform fortiswitch.
    mcp_server.configure({mcp_server.STORE_VARIABLE: str(tmp_path / "audit.sqlite"),
                          mcp_server.TENANT_VARIABLE: TENANT, mcp_server.CATALOG_VARIABLE: "fortios"})
    listed = mcp_server.list_rules(platform="fortiswitch")
    assert len(listed) == 27 and all(rule["id"].startswith("fortiswitch.") for rule in listed)
    detail = mcp_server.rule_detail("fortiswitch.scope.custom-command", platform="fortiswitch")
    assert detail["id"] == "fortiswitch.scope.custom-command" and "body" in detail["evidence_fields"]
    status = mcp_server.audit_status(platform="fortiswitch")
    summary = mcp_server.findings_summary(platform="fortiswitch")
    assert "fsw-a" in _strings(status) and "fsw-a" in _strings(summary)
    stored = mcp_server.list_findings("fsw-a")
    assert "fswd1-cc" in _strings(stored)


def test_delegated_collection_refuses_a_fortiswitch(tmp_path):
    path = _inventory(tmp_path, ("fsw-a", SN224, {}))
    devices = inventory.load(path)
    record, section = inventory.resolved(devices, inventory.device(devices, "fsw-a"))
    with pytest.raises(collect.CollectError, match="Delegation requires SSH on FortiOS"):
        collect.check_delegated_target(record, section, Credential())


@pytest.mark.parametrize("serial", (SN324, SN324B))
def test_the_324g_build_is_tested_and_its_idle_ports_are_evaluated(tmp_path, monkeypatch, capsys, serial):
    _inventory(tmp_path, ("fsw-a", serial, {}))
    fake_ssh(tmp_path, monkeypatch, captured(F80_324 / "good" / "ro", serial), serial)
    _code, report, err = _collect_cli(tmp_path, capsys, "fsw-a", {})
    assert "warnings" not in report, (report.get("warnings"), err)
    assert report["rule_status"]["fortiswitch.l2.idle-port-enabled"]["status"] == "evaluated"


def test_switch_build_outside_the_tested_list_is_a_warning_only(tmp_path, monkeypatch, capsys):
    from netops_auditor import cli
    _inventory(tmp_path, ("fsw-a", SN108, {}))
    fake_ssh(tmp_path, monkeypatch, captured(F60 / "good" / "sa", SN108), SN108)
    policy = {"fortiswitch_uplink_ports": {SN108: {"ports": ["port1"], "complete": True}}}
    _code, tested_run, _ = _collect_cli(tmp_path, capsys, "fsw-a", policy)
    monkeypatch.setattr(audit, "TESTED_SWITCH_FIRMWARE", (("FortiSwitch-108E", "7.4.8 build0900"),))
    code, untested, err = _collect_cli(tmp_path, capsys, "fsw-a", policy)
    assert code in (cli.EXIT_OK, cli.EXIT_INCOMPLETE), err
    warning, = [item for item in untested["warnings"] if item["target"] == "fsw-a"]
    assert (warning["code"], warning["platform"], warning["model"], warning["device_version"]) == (
        "firmware_untested", "fortiswitch", "FortiSwitch-108E", "7.4.9 build0946")
    assert "warnings" not in tested_run
    assert untested["rule_status"] == tested_run["rule_status"]
    # A read-only super_admin profile cannot read the switch build: the version is unknown.
    fake_ssh(tmp_path, monkeypatch, captured(F60 / "good" / "ro-sa", SN108), SN108)
    _code, hidden, _ = _collect_cli(tmp_path, capsys, "fsw-a", policy)
    assert any(item["target"] == "fsw-a" and item["code"] == "firmware_version_unknown" for item in hidden["warnings"])
