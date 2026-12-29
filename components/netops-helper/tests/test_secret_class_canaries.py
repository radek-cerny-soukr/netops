"""Secret-class canaries: class x platform matrix over the Helper paths and sinks (docs/security/secret-classes.md).

Every syntax form of netops_core.secret_classes gets a synthetic marker value and runs through the Helper path on
which such text arrives today:

  config  the configuration capture of the platform (config_read / config_backup), then the response chain; the
          sinks are the snapshot text, the saved snapshot record and the backup record;
  read    the read steps that engine._ssh_read runs for the query that prints such text, then the response chain
          (engine._redact_output); the sinks are the MCP answer, the page cache and the text behind
          content_sha256.

No form of the marker (raw, JSON, URL, hex, base64, see test_secret_canaries.canary_forms) may remain in a sink.
The end-to-end tests run engine.ssh_read and the MCP config_read/config_backup paths with fake device transport.
They check the MCP answer, page cache, content_sha256, audit file and records reopened from disk; the audit
records of config_read/config_backup carry metadata only and are checked against that schema. New syntax awaiting
value-only redaction is a strict xfail named by the corresponding work package (Syntax.package); a form with a
package and a closed former gap (SYNTAX_KEPT) must also keep its syntax around the mask.
"""
from __future__ import annotations

from netops_helper import configuration as config_host
import base64
import hashlib
import json
from pathlib import Path
import re
from uuid import UUID

import pytest

from conftest import _plain_query, _target
from netops_core.audit import Recorder
from netops_core.secret_classes import BY_ID, CLASSES, PLATFORMS
from netops_core.plugins.ju.read.hcfg import redact_junos_sa_keys
from netops_core.plugins.lx.disclosure import sanitize_linux
from netops_core.plugins.ru.disclosure import sanitize_ruckus
import netops_helper.audit as audit
from netops_core.plugins.cs.read import hcfg
from netops_helper import configuration, engine, plugin_host, sanitize
from test_config_diff_ios_family import _call, env  # noqa: F401 (pytest fixture)
from test_config_history_fortios import fortios_spec  # noqa: F401 (pytest fixture)
from test_secret_canaries import canary_forms

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
REPOSITORY = ROOT.parents[1]
HELPER_PLATFORM = {
    "ios": "cisco_ios", "nxos": "cisco_nxos", "eos": "arista_eos", "exos": "exos",
    "junos": "juniper_junos", "voss": "fabric_engine", "fortios": "fortinet", "fortiadc": "fortiadc",
    "ruckus": "ruckus_unleashed", "linux": "linux",
}
CONFIG_BASE = {
    "exos": REPOSITORY / "tests/v1/fixtures/exos_clean.conf",
    "junos": FIXTURES / "real/juniper_junos_els/junos_config_vjunosswitch_26.2R1.7/config_display_set_admin.out",
    "fortios": REPOSITORY / "tests/v1/fixtures/fortios_clean.conf",
}


def marker(class_id: str, platform: str, index: int) -> str:
    seed = f"{class_id}:{platform}:{index}".encode()
    form = BY_ID[class_id].syntax[index].form
    digest = hashlib.sha256(seed).digest()
    if class_id == "ipsec-sa-key":
        return digest.hex() if form.startswith("auth-trunc ") else digest.hex()[:32]
    if form.startswith(("PrivateKey = ", "PresharedKey = ")):
        return base64.b64encode(digest).decode()
    if "PVEAPIToken=" in form:
        return str(UUID(bytes=digest[:16], version=4))
    if "$apr1$" in form:
        return digest.hex()[:22]
    return "Kc%s%s%02dQv" % (re.sub(r"[^a-z]", "", class_id)[:8], platform, index)


def _lines(form: str, value: str) -> str:
    # " / " separates the lines of one syntax form.
    return form.replace(" / ", "\n").replace("{secret}", value) + "\n"


# ---------------------------------------------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------------------------------------------

def fortios_block(text: str) -> str:
    """A complete FortiOS configuration block around the lines of one syntax form."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines[0].startswith("config "):
        return "config system global\n" + "".join("    %s\n" % line for line in lines) + "end\n"
    table = any(line.startswith("edit ") for line in lines[1:])
    body = ["    " + line if line.startswith("edit ") else ("        " if table else "    ") + line for line in lines[1:]]
    return "\n".join([lines[0], *body, *(["    next"] if table else []), "end"]) + "\n"


def _stream(redactor, text: str, *, normalizer=None):
    try:
        if normalizer:
            normalizer.feed(text.encode("utf-8"))
            normalizer.finish()
        else:
            redactor.feed(text.encode("utf-8"))
        content, hidden, count = redactor.finish()
    finally:
        redactor.close()
    return content


def config_capture(platform: str, text: str):
    """Capture with the platform adapter. A refusal propagates as a typed error."""
    from netops_core.plugins.cs.read import config_cisco_ios
    from netops_helper import config_indented
    from netops_core.plugins.xt.disclosure import config_exos, config_fabric_engine_adapter
    from netops_core.plugins.ft.disclosure import config_fortiadc
    from netops_core.plugins.ar.read.hcfg import EosStreamRedactor
    from netops_core.plugins.ju.read.config_junos_adapter import JunosSetRedactor
    if platform == "ios":
        redactor = engine._ios_family_redactor(HELPER_PLATFORM[platform])
        assert redactor is config_cisco_ios.StreamRedactor
        return _stream(redactor((), "all"),
                       "Building configuration...\n\nCurrent configuration : 512 bytes\n!\nversion 15.9\n!\n"
                       + text + "!\nend\n")
    if platform == "nxos":
        redactor = engine._ios_family_redactor(HELPER_PLATFORM[platform])
        assert redactor is hcfg.NxosStreamRedactor
        return _stream(redactor((), "all"),
                       "\n!Command: show running-config\n!Time: Sat Nov 14 18:01:46 2026\n\nversion 9.3(12)\n"
                       + text)
    if platform == "eos":
        return _stream(config_indented.bind_redactor(EosStreamRedactor)((), "all"),
                       "! Command: show running-config\n!\n" + text + "!\nend\n")
    if platform == "exos":
        return _stream(config_exos.StreamRedactor((), "all"), CONFIG_BASE["exos"].read_text() + text)
    if platform == "junos":
        return _stream(config_indented.bind_redactor(JunosSetRedactor)((), "all"),
                       CONFIG_BASE["junos"].read_text() + text)
    if platform == "fortios":
        return _stream(configuration.StreamRedactor((), "all"), CONFIG_BASE["fortios"].read_text()
                       + fortios_block(text))
    if platform == "fortiadc":
        policy = config_fortiadc.policy_for(config_fortiadc.SUPPORTED, configuration=config_host)
        capture = configuration.StreamRedactor((), "all", policy=policy)
        normalizer = config_fortiadc.Normalizer(capture.feed, capture.maximum)
        return _stream(capture, fortios_block(text), normalizer=normalizer)
    if platform == "fabric_engine":
        projected, _ = config_fabric_engine_adapter.project(text, "snapshot", transport_complete=True)
        return projected
    raise AssertionError("no configuration capture for " + platform)


def config_sinks(platform: str, text: str) -> dict[str, bytes]:
    content = config_capture(platform, text)
    if isinstance(content, str):
        # Fabric Engine projects JSON Lines and does not use this snapshot store.
        return {"config:projection": sanitize.redact_response(content, ()).encode()}
    content = configuration.response_content(content, ())
    snapshot = configuration.Snapshot(
        scope=("canary",), text=content, hidden=configuration.HiddenRecords(), created=0.0, redacted_count=0,
        section="all", firmware=("canary",), profile=configuration.PROFILE)
    page = content.page(0, content.total)[0]
    sinks = {"config:snapshot": page.encode(), "config:content_sha256-input": page.encode()}
    for origin in (None, "backup"):
        started = "2026-01-01T00:00:00Z" if origin == "backup" else None
        record = configuration._encode_saved_snapshot(
            snapshot, "canary-target", "cfg_" + "0" * 32, "2026-01-01T00:00:01Z", origin=origin, started=started)
        saved = json.loads(record)
        assert saved["text"] == page and saved["content_sha256"] == content.sha256
        assert saved.get("origin") == origin and saved.get("started_at") == started
        sinks["config:saved-%s" % (origin or "snapshot")] = record
    assert hashlib.sha256(page.encode()).hexdigest() == content.sha256
    return sinks


def _ipsec(text):
    from netops_core.plugins.ft.disclosure import sanitize_forti
    return sanitize_forti.redact_fortios_ipsec_keys(text)


def _junos_diff(text):
    from netops_core.plugins.ju.read.config_junos_adapter import compare_lines

    section = "system login user operator authentication" if text.startswith("encrypted-password ") else "snmp"
    closing = "+ }\n" if text.rstrip().endswith("{") else ""
    lines, _ = compare_lines(f"[edit {section}]\n+ " + text + closing)
    return "\n".join(lines)


# (platform, pattern of the form) -> the read steps of engine._ssh_read for the query that prints it.
READ_STEPS = (
    ("ios", r"^Community (?:name|Index|SecurityName):|security model",
     lambda text: sanitize._cisco_mgmt().redact_ios_management("snmp_statistics", text, classic_ios=True)[0]),
    ("ios", r"esp sas", hcfg.sanitize__redact_cisco_sa_keys),
    ("nxos", r"network-operator$",
     lambda text: sanitize._cisco_mgmt().nxos_management_output("snmp_statistics", text)[0]),
    ("eos", r"^Community name:", lambda text: sanitize.eos_management_status("snmp_status", text)),
    ("exos", r"<Warn:SNMP", lambda text: plugin_host.xt_layer("disclosure.sanitize_exos").redact_exos_log_commands(
        "12/05/2026 10:00:00.00 " + text, sanitize.redact_device_log)),
    ("exos", r"^Shared secret", lambda text: plugin_host.xt_layer("read.read_exos_services").redact_credentials(
        text, mask_log_values=sanitize._mask_log_values)),
    ("junos", r"Encryption key", redact_junos_sa_keys),
    ("junos", r"^encrypted-password|^community .*\{$", _junos_diff),
    ("junos", r"^snmp\s*\{", lambda text: text),
    ("arubaos-switch", r"", lambda text: text),
    ("aos-cx", r"", lambda text: text),
    ("asa", r"", lambda text: text),
    ("huawei", r"", lambda text: text),
    ("mikrotik", r"", lambda text: text),
    ("wlc", r"", lambda text: text),
    ("fortios", r"SK_|enc:|dec:", _ipsec),
    ("fortios", r"^access_token=", lambda text: text),
    ("fortiadc", r"^GET ", lambda text: text),
    # ZoneFlex `get encryption <wlan>` lines (security-live.json): the ZoneFlex security read step of engine.ssh_read.
    ("ruckus", r"^(?:WPA PassPhrase|(?:Auth|Acct)\(P\) Secret|Key [1-4]:(?:64|128)-bit)",
     lambda text: sanitize_ruckus.redact_zoneflex_security(text, (), host=plugin_host.host())),
    ("ruckus", r"", lambda text: sanitize.redact_ruckus_secrets(text, ())),
    # engine._ssh_read: a Linux read masks a RADIUS clients record (`<prefix> <secret>`) before the response chain.
    ("linux", r"", sanitize_linux.redact_linux_radius_clients),
)
# The step engine._ssh_read applies to every read of the platform, whatever the query.
EVERY_READ_STEP = {"linux": sanitize_linux.redact_linux_radius_clients}


def read_steps(platform: str, form: str):
    for name, pattern, steps in READ_STEPS:
        if name == platform and re.search(pattern, form.strip()):
            return steps
    return None


def read_sinks(platform: str, form: str, text: str, secrets=()) -> dict[str, bytes]:
    steps = None if secrets else read_steps(platform, form)
    prepared = steps(text) if steps else text
    published = sanitize.redact_response(prepared, secrets)
    return {"read:answer": published.encode(), "read:content_sha256-input": published.encode(),
            "read:redact": sanitize.redact(prepared, secrets).encode()}


def cases():
    found = []
    for item in CLASSES:
        for index, syntax in enumerate(item.syntax):
            path = "read" if item.id == "known-target-secret" or read_steps(syntax.platform, syntax.form) else "config"
            found.append((item.id, syntax.platform, index, syntax.form, path, syntax.package))
    return found


CASES = cases()
def _ids(case):
    return "%s-%s-%d" % case[:3]


def leaks(sinks: dict[str, bytes], value: str) -> list[str]:
    return ["%s as %s" % (sink, form) for sink, content in sorted(sinks.items())
            for form, needle in canary_forms(value) if needle and needle in content]


class RedactionMismatch(AssertionError):
    """A completed read or capture did not redact just the credential value."""


# Former known gaps closed in 1.0.18: like a form with a package, they keep their syntax around the mask.
SYNTAX_KEPT = frozenset({
    ("protocol-key", 'configure bgp neighbor 192.0.2.2 password encrypted "{secret}"'),
    ("protocol-key", 'configure vrrp vlan v10 vrid 1 authentication simple-password "{secret}"'),
    ("aaa-shared-secret", "192.0.2.0/24 {secret}"),
})


def case_parameter(case):
    *_, package = case
    if package:
        return pytest.param(case, marks=pytest.mark.xfail(strict=True, raises=RedactionMismatch,
                                                         reason=f"credential redaction pending in {package}"))
    return case


@pytest.mark.parametrize("case", [case_parameter(case) for case in CASES], ids=_ids)
def test_every_secret_class_value_stays_hidden_on_its_path(case):
    class_id, platform, index, form, path, package = case
    value = marker(class_id, platform, index)
    text = _lines(form, value)
    secrets = (value,) if class_id == "known-target-secret" else ()
    sinks = config_sinks(platform, text) if path == "config" else read_sinks(platform, form, text, secrets)
    found = leaks(sinks, value)
    if found:
        raise RedactionMismatch((class_id, platform, form, found))
    if package or (class_id, form) in SYNTAX_KEPT:
        # A previous rule can hide the value by masking the whole statement. Version 2 preserves the syntax.
        line = form.rsplit(" / ", 1)[-1].strip()
        prefix, _, suffix = line.partition("{secret}")
        public = sinks["config:snapshot" if path == "config" else "read:answer"].decode()
        if not any(row.strip().startswith(prefix) and row.strip().endswith(suffix) for row in public.splitlines()):
            raise RedactionMismatch((class_id, platform, form, "credential syntax also masked"))


def test_the_matrix_covers_every_class_and_platform_of_the_taxonomy():
    covered = {(class_id, platform, index, form) for class_id, platform, index, form, _, _ in CASES}
    assert covered == {(item.id, syntax.platform, index, syntax.form) for item in CLASSES
                       for index, syntax in enumerate(item.syntax)}
    assert {platform for _, platform, _, _ in covered} == set(PLATFORMS)


# ---------------------------------------------------------------------------------------------------------------
# End to end: MCP answer, page cache, content_sha256, audit (engine.ssh_read) and saved snapshot/backup records
# ---------------------------------------------------------------------------------------------------------------

@pytest.fixture()
def audit_log(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit, "_RECORDER", Recorder(path, "helper"))
    monkeypatch.setattr(engine, "record", audit.record)
    return path


def _response_cases(platform):
    """Forms of ``platform`` that the response chain alone hides today (their read has no other step than the step of
    every read of the platform, EVERY_READ_STEP)."""
    found = []
    step = EVERY_READ_STEP.get(platform, lambda text: text)
    for class_id, case_platform, index, form, _, _ in CASES:
        value = marker(class_id, case_platform, index)
        if case_platform == platform and value not in sanitize.redact_response(step(_lines(form, value)), ()):
            found.append((value, _lines(form, value)))
    return found


@pytest.mark.parametrize("platform", sorted(set(HELPER_PLATFORM.values()) - {"fabric_engine", "ruckus_unleashed"}))
def test_ssh_read_sinks_carry_no_secret_class_value(platform, monkeypatch, audit_log):
    short = next(name for name, helper in HELPER_PLATFORM.items() if helper == platform)
    known = "Kcknown%sQv" % short
    selected = _response_cases(short)
    output = "".join(text for _, text in selected) + "echo of the login secret " + known + "\n"
    query, _ = _plain_query(platform)
    monkeypatch.setattr(engine, "_verified_read", lambda *args, **kwargs: (0, output))
    target = _target(platform, query, secret=known)
    engine._SSH_PAGE_CACHE.clear()
    try:
        page = engine.ssh_read(target, platform, query, None, 0, 48_000, None)
    except ValueError as error:  # a refused read returns no device text at all
        page = {"error": str(error)}
    # The page cache keeps the redacted text of each read (entry[2]); the set of secrets it was redacted with stays
    # in memory to recheck a continuation and is never served.
    cache = repr([entry[1:3] for entry in engine._SSH_PAGE_CACHE.values()]).encode()
    answer = json.dumps(page, ensure_ascii=False).encode()
    sinks = {"answer": answer, "cache": cache, "audit": audit_log.read_bytes() if audit_log.exists() else b""}
    text = page.get("untrusted_device_output")
    if text is not None and page.get("complete"):
        # content_sha256 names exactly the text the client receives: its input carries no canary either.
        assert page["content_sha256"] == hashlib.sha256(text.encode()).hexdigest()
    found = [leak for value, _ in selected for leak in leaks(sinks, value)] + leaks(sinks, known)
    assert not found, found
    assert selected, "no response-chain form for " + platform


def test_a_linux_read_masks_a_radius_client_record(monkeypatch, audit_log):
    value = marker("aaa-shared-secret", "linux", 24)
    assert "192.0.2.0/24 {secret}" == BY_ID["aaa-shared-secret"].syntax[24].form
    output = "192.0.2.0/24 " + value + "\n198.51.100.0/24 dev eth0 proto kernel scope link\n"
    query, _ = _plain_query("linux")
    monkeypatch.setattr(engine, "_verified_read", lambda *args, **kwargs: (0, output))
    engine._SSH_PAGE_CACHE.clear()
    page = engine.ssh_read(_target("linux", query), "linux", query, None, 0, 48_000, None)
    cache = repr([entry[1:3] for entry in engine._SSH_PAGE_CACHE.values()]).encode()
    sinks = {"answer": json.dumps(page, ensure_ascii=False).encode(), "cache": cache, "audit": audit_log.read_bytes()}
    assert not leaks(sinks, value)
    assert "192.0.2.0/24 <REDACTED>" in page["untrusted_device_output"]
    assert "198.51.100.0/24 dev eth0 proto kernel scope link" in page["untrusted_device_output"]


@pytest.mark.parametrize("platform", ["cisco_ios", "cisco_xe"])
def test_a_cisco_read_keeps_the_prefix_and_state_rows_of_show_ip_cef(platform, monkeypatch, audit_log):
    # Network facts in the `<prefix> <word>` shape of a RADIUS clients record: no Cisco read masks them.
    from test_sanitize import SHOW_IP_CEF

    query, _ = _plain_query(platform)
    monkeypatch.setattr(engine, "_verified_read", lambda *args, **kwargs: (0, SHOW_IP_CEF))
    engine._SSH_PAGE_CACHE.clear()
    page = engine.ssh_read(_target(platform, query), platform, query, None, 0, 48_000, None)
    text = page["untrusted_device_output"]
    assert "<REDACTED>" not in text
    rows = [row.rstrip() for row in text.splitlines()]
    for row in SHOW_IP_CEF.splitlines():
        assert row in rows, (row, text)


# The Helper audit records of config_read and config_backup are metadata only: the recorder accepts a closed field
# set (netops_core.audit.FIELDS) and the device-call audit fills it with arguments and result scalars
# (engine._audit_fields), never with configuration text. This checks that schema, not masking.
_CONFIG_AUDIT_FIELDS = frozenset({
    "timestamp", "component", "event", "operation_id", "device", "status", "platform", "offset",
    "total_bytes", "returned_bytes", "result_sha256", "pagination_source", "transport", "rc"})


def _assert_config_audit_metadata(audit_file, snapshot):
    records = [json.loads(line) for line in audit_file.read_text().splitlines()]
    calls = [record for record in records if record["event"] in ("config_read", "config_backup")]
    assert sorted((record["event"], record["status"]) for record in calls) == [
        ("config_backup", "ok"), ("config_backup", "started"), ("config_read", "ok"), ("config_read", "started")]
    for record in calls:
        assert set(record) <= _CONFIG_AUDIT_FIELDS, record
        assert all(type(value) in (str, int) for value in record.values()), record
        assert record["component"] == "helper" and record["device"] == "router-b", record
    read_done = next(record for record in calls if record["event"] == "config_read" and record["status"] == "ok")
    # The read is identified by the digest of the text the client received, not by the text.
    assert read_done["result_sha256"] == snapshot["content_sha256"]


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_clean_capture_writes_readable_snapshot_and_backup(fortios_spec, env, tmp_path, monkeypatch):
    from netops_helper.history import store

    root = tmp_path / "config-history"
    monkeypatch.setenv("NETOPS_CONFIG_HISTORY_DIR", str(root))
    monkeypatch.setenv("NETOPS_HISTORY_DIR", str(tmp_path / "history"))
    monkeypatch.setattr(store, "_filesystem", lambda _: (1 << 30, 768 << 20))
    env["spec"]["command"] = "show"
    syntax = 'config system admin / edit operator / set password ENC {secret}'
    value = "KcSyntheticArchiveQv"
    env["wire"].config += fortios_block(_lines(syntax, value))
    target = {"target": "router-b", "platform": "fortios"}
    options = {**target, "section": "all", "include_all": True, "redaction": "full"}

    read_reply = _call(env, "config_read", options)
    backup_reply = _call(env, "config_backup", target)
    assert not read_reply["isError"] and not backup_reply["isError"]
    snapshot, backup = read_reply["structuredContent"], backup_reply["structuredContent"]
    assert snapshot["history_retained"] and backup["history_retained"]
    page = snapshot["untrusted_device_output"]
    assert "config system admin" in page and "set password" in page

    files = {path.name: path.read_bytes() for path in root.glob("*/*.json")}
    assert len(files) == 2
    documents = {record["origin"]: record for record in map(json.loads, files.values())}
    assert {origin: record["snapshot_id"] for origin, record in documents.items()} == {
        "read": snapshot["snapshot_id"], "backup": backup["snapshot_id"]}
    assert documents["read"]["text"] == page
    assert documents["backup"]["started_at"] <= documents["backup"]["approved_at"]
    assert not leaks(files, value)
    # The MCP answers and the in-memory snapshot cache that pages them.
    cached = [snapshot.text.page(0, snapshot.text.total)[0] for snapshot in configuration._SNAPSHOTS.values()]
    assert "set password" in "\n".join(cached)
    sinks = {"answer": json.dumps([read_reply, backup_reply], default=str).encode(), "cache": "\n".join(cached).encode()}
    assert not leaks(sinks, value)
    _assert_config_audit_metadata(env["helper"] / "operations.jsonl", snapshot)

    configuration._SNAPSHOTS.clear()
    for record in documents.values():
        assert record["content_sha256"] == hashlib.sha256(record["text"].encode()).hexdigest()
        saved = _call(env, "config_read", {**options, "snapshot_id": record["snapshot_id"], "limit": 128})
        assert not saved["isError"] and saved["structuredContent"]["content_sha256"] == record["content_sha256"]


def test_device_refusal_propagates_as_a_refusal():
    with pytest.raises(configuration.ConfigurationRefusedError):
        config_sinks("junos", "set system /* ACCESS-DENIED */;\n")
