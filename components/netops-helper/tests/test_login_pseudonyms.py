"""1.0.19: names of failed management logins that are not accounts of the target become stable pseudonyms.

Real failed-login captures (``netops-core/tests/fixtures/failed-login`` and the Switch Engine 4220 capture of the Helper
fixtures) run through the real Helper read path with only the physical SSH backend replaced:

- IOS, IOS XE, NX-OS, Switch Engine (EXOS) and Junos: the root bridge ``netops.worker.HelperBridge.call`` ->
  ``Proxy.request`` -> FastMCP ``server.ssh_read`` -> ``engine.ssh_read`` -> ``Proxy.response`` -> the worker's final
  redaction (``test_config_diff_ios_family.env``); a saved configuration comes from ``config_backup`` on the same path.
- Linux: FastMCP ``server.ssh_read`` (``service_logs_recent``) with the SSH exec read replaced.
- FortiOS: FastMCP ``server.fortios_diagnostics`` (recipe ``logs``) on the real diagnostic shell over the recorded
  60F session, whose ``execute log display`` answers the captured event log.

Arista EOS writes its failed SSH logins only to ``/var/log/secure``, which the Helper does not read.
"""
from __future__ import annotations

import asyncio
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import re

import pytest

from support.shells import patch_shell
from netops_core import failed_login, pseudonym
from netops_core.disclosure_strict import assert_idempotent, assert_subset
from netops_core.disclosure_strict.markers import LOG_BODY
from netops_helper import engine, login_pseudonyms, server
from netops_helper.read_policy import READ_QUERIES

import test_config_diff_ios_family as family
from test_config_diff_ios_family import env  # noqa: F401
import test_config_junos_junos_config as junos
from conftest import _target
from test_error_branches_helper_engine import _OpenSession

COMPONENTS = Path(__file__).resolve().parents[2]
FAILED_LOGIN = COMPONENTS / "netops-core/tests/fixtures/failed-login"
REAL = Path(__file__).parent / "fixtures" / "real"
SWITCH_ENGINE = REAL / "exos" / "switch-engine_33.7.1.6-patch1-32"
SWITCH_ENGINE_CONFIG = COMPONENTS / "netops-auditor/tests/fixtures/exos-switch-engine"
MISSING = "netops-nouser-1019"
# The real diagnostic shell over a recorded session (the tests replace the attribute of the engine).
_SHELL = engine._FortiosDiagnosticShell

# platform -> (query, capture, NetOps login of the target, the non-existent name, names that stay visible)
CASES = {
    # IOS logs the first 15 characters of the name.
    "cisco_ios": ("log_messages", FAILED_LOGIN / "cisco_ios/show-logging-login.txt", "netops-check",
                  "netops-nouser-1", ("netops-check", "netops-admin", "netops-ro")),
    "cisco_xe": ("log_messages", FAILED_LOGIN / "cisco_xe/cisco_xe_login.txt", "netops-check", MISSING,
                 ("netops-check", "netops-ro")),
    # sshd says the account exists ("Authentication failure for netops-check").
    "cisco_nxos": ("log_messages", FAILED_LOGIN / "cisco_nxos/nxos-login-excerpt.log", "b-user", MISSING,
                   ("netops-check",)),
    # user02 is the NetOps login; user01 has no account list without a saved configuration.
    "extreme_exos": ("log_warnings", SWITCH_ENGINE / "4220-log-nvram-warning.out", "user02", "user01", ("user02",)),
    # netops-ro failed and then logged in successfully in the same answer.
    "juniper_junos_els": ("log_messages", FAILED_LOGIN / "juniper_junos/messages.log", "b-user", MISSING,
                          ("netops-ro",)),
}


def _install_root(state: Path, monkeypatch) -> Path:
    from netops import files

    (state / "helper").mkdir(parents=True, exist_ok=True, mode=0o700)
    monkeypatch.setattr(files, "STATE", state)
    monkeypatch.setattr(pseudonym, "_KEYS", {})
    monkeypatch.setattr(login_pseudonyms, "_ACCOUNTS", OrderedDict())
    path = state / "helper" / pseudonym.ROOT_FILE
    pseudonym.create_root(path)  # as init and the bootstrap do
    return path


def _key(path: Path) -> pseudonym.PseudonymKey:
    return pseudonym.load_key(path, create=False)


def _expected(platform: str, source: str, key, *names: str) -> str:
    """``source`` with ``names`` replaced by pseudonyms on every failed-login line that carries them."""
    lines = []
    for line in source.splitlines(keepends=True):
        for pattern in failed_login.patterns(platform):
            found = pattern.regex.search(line)
            if found:
                if pattern.kind == "failed" and found.group("name") in names:
                    line = line.replace(found.group("name"), key.user(found.group("name")))
                break
        lines.append(line)
    return "".join(lines)


def _assert_only_missing_changed(platform, source, output, key, missing, visible):
    missing = (missing,) if isinstance(missing, str) else tuple(missing)
    assert output == _expected(platform, source, key, *missing)
    for name in missing:
        assert key.user(name) in output
    for name in visible:
        assert name in output
    # Every other line is returned unchanged.
    changed = [number for number, (old, new) in enumerate(zip(source.splitlines(), output.splitlines()))
               if old != new]
    assert changed and all(any(name in source.splitlines()[number] for name in missing) for number in changed)


# --- the bridge path ----------------------------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def log_specs(monkeypatch):
    monkeypatch.setitem(family.SPECS, "juniper_junos_els", {
        "enrolled": "juniper_junos_els", "queries": ["version"], "command": junos.adapter.COMMAND,
        "identity": {"show version": junos.VERSION, "show version | no-more": junos.VERSION,
                     junos.adapter.VISIBILITY_COMMAND: "Count: 0 lines\n"},
        "config": junos.CONFIG, "b_secret": junos.B_SECRET,
    })
    for platform, (query, capture, login, _, _) in CASES.items():
        spec = family.SPECS[platform]
        command = READ_QUERIES[platform][query].command
        monkeypatch.setitem(family.SPECS, platform, {
            **spec, "queries": [*spec["queries"], query], "b_login": login,
            "identity": {**spec["identity"], command: capture.read_text(encoding="utf-8")}})


@pytest.fixture
def root(env, tmp_path, monkeypatch):  # noqa: F811
    return _install_root(tmp_path / "state", monkeypatch)


@pytest.fixture
def history(tmp_path, monkeypatch):
    """The configuration history of the Helper state (test_config_backup.archive_paths, small_store)."""
    from netops_helper.history import store

    monkeypatch.setenv("NETOPS_CONFIG_HISTORY_DIR", str(tmp_path / "config-history"))
    monkeypatch.setenv("NETOPS_HISTORY_DIR", str(tmp_path / "history"))
    monkeypatch.setattr(store, "BUDGET_BYTES", 64 * 1024 * 1024)
    monkeypatch.setattr(store, "FREE_MINIMUM_BYTES", 4 * 1024 * 1024)
    monkeypatch.setattr(store, "_filesystem", lambda _: (512 * 1024 * 1024, 256 * 1024 * 1024))


def _backup(env, platform):  # noqa: F811
    result = family._call(env, "config_backup", {"target": "router-b", "platform": platform})
    assert result["isError"] is False and result["structuredContent"]["history_retained"] is True, (
        result["content"][0]["text"])


def _bridge_read(env, query):  # noqa: F811
    result = family._call(env, "ssh_read", {"target": "router-b", "platform": env["platform"], "query": query,
                                            "max_bytes": 48000})
    assert result["isError"] is False, result
    data = result["structuredContent"]
    assert data["ok"] is True and data["next_offset"] is None, data
    assert json.loads(result["content"][0]["text"]) == data
    # content_sha256 describes the text the client receives, pseudonyms included.
    assert data["content_sha256"] == hashlib.sha256(data["untrusted_device_output"].encode()).hexdigest()
    return data["untrusted_device_output"]


@pytest.mark.parametrize("env", sorted(CASES), indirect=True)
def test_only_the_missing_name_gets_a_pseudonym(env, root):  # noqa: F811
    query, capture, login, missing, visible = CASES[env["platform"]]
    source = capture.read_text(encoding="utf-8")
    output = _bridge_read(env, query)
    _assert_only_missing_changed(env["platform"], source, output, _key(root), missing, visible)


def _assert_strict_login_body_hidden(platform, standard, raw_name, alias):
    result = assert_idempotent(platform, "log", standard)
    assert_subset(standard, result.text, result, platform=platform)
    assert alias in standard
    assert alias not in result.text and raw_name not in result.text
    for record, strict in zip(standard.splitlines(), result.text.splitlines(), strict=True):
        if alias in record:
            assert raw_name not in record
            assert strict.endswith(LOG_BODY) and record.startswith(strict.removesuffix(LOG_BODY))


@pytest.mark.parametrize("env,platform", [("extreme_exos", "exos"), ("juniper_junos_els", "juniper_junos_els")],
                         indirect=["env"])
def test_strict_log_hides_failed_login_bodies_after_ssh_read(env, platform, root):  # noqa: F811
    query, _, _, missing, _ = CASES[env["platform"]]
    _assert_strict_login_body_hidden(platform, _bridge_read(env, query), missing, _key(root).user(missing))


@pytest.mark.parametrize("env", ["cisco_xe"], indirect=True)
def test_the_same_name_has_the_same_pseudonym_on_another_target_and_after_a_restart(env, root, monkeypatch):  # noqa: F811
    key = _key(root)
    first = _bridge_read(env, "log_messages")
    # Another enrolled target with its own login, then a new process (keys and caches are per process).
    inventory = json.loads((env["helper"] / "inventory.json").read_text())
    for device in inventory["devices"]:
        device["helper"]["enabled_queries"] = list(family.SPECS["cisco_xe"]["queries"])
    family.write_private(env["helper"] / "inventory.json", json.dumps(inventory).encode(), replace=True)
    other = family._call(env, "ssh_read", {"target": "router-a", "platform": "cisco_xe", "query": "log_messages",
                                           "max_bytes": 48000})
    assert other["isError"] is False, other
    monkeypatch.setattr(pseudonym, "_KEYS", {})
    restarted = family.worker.HelperBridge()
    again = asyncio.run(restarted.call(server.mcp, "ssh_read", {
        "target": "router-b", "platform": "cisco_xe", "query": "log_messages", "max_bytes": 48000}))
    for text in (first, other["structuredContent"]["untrusted_device_output"],
                 again["structuredContent"]["untrusted_device_output"]):
        assert key.user(MISSING) in text and MISSING not in text
    # router-a logs in as a-user: netops-check has no account list there and gets the same kind of pseudonym.
    assert key.user("netops-check") in other["structuredContent"]["untrusted_device_output"]
    assert again["structuredContent"]["untrusted_device_output"] == first


def _switch_engine(env, monkeypatch):  # noqa: F811
    monkeypatch.setitem(env["spec"], "identity", {
        **env["spec"]["identity"],
        "show version": (SWITCH_ENGINE / "4220-version.out").read_text(),
        "show switch": (SWITCH_ENGINE / "4220-switch.out").read_text()})
    return (SWITCH_ENGINE_CONFIG / "4220-12P-4X__show-configuration.conf").read_text()


@pytest.mark.parametrize("env", ["extreme_exos"], indirect=True)
def test_accounts_of_the_saved_configuration_stay_visible(env, root, history, monkeypatch):  # noqa: F811
    """Switch Engine 4220: the captured configuration has the accounts user01 and user02 of the captured log."""
    configuration = _switch_engine(env, monkeypatch)
    source = CASES["extreme_exos"][1].read_text(encoding="utf-8")
    key = _key(root)
    assert key.user("user01") in _bridge_read(env, "log_warnings")
    env["wire"].config = configuration
    _backup(env, "extreme_exos")
    reads = len(env["wire"].calls)
    assert _bridge_read(env, "log_warnings") == source
    # The account list comes from the saved file: the log read sends no configuration command.
    commands = [command for _, command, _ in env["wire"].calls[reads:]]
    assert READ_QUERIES["extreme_exos"]["log_warnings"].command in commands
    assert env["spec"]["command"] not in commands


@pytest.mark.parametrize("env", ["extreme_exos"], indirect=True)
def test_a_new_saved_configuration_replaces_the_account_list(env, root, history, monkeypatch):  # noqa: F811
    configuration = _switch_engine(env, monkeypatch)
    source = CASES["extreme_exos"][1].read_text(encoding="utf-8")
    key = _key(root)
    account = next(line for line in configuration.splitlines(keepends=True)
                   if line.startswith("create account admin user01 "))
    for config, expected in ((configuration, source),
                             # The account user01 was removed; user02 is still the NetOps login.
                             (configuration.replace(account, ""), _expected("extreme_exos", source, key, "user01"))):
        env["wire"].config = config
        _backup(env, "extreme_exos")
        assert _bridge_read(env, "log_warnings") == expected
    assert key.user("user01") in expected and "user02" in expected


def test_the_newest_full_snapshot_is_used_after_many_newer_partial_ones(monkeypatch):
    from netops_helper import configuration

    full = 'config system admin\n    edit "alice"\n    next\nend\n'
    partial = 'config system interface\n    edit "port1"\n    next\nend\n'
    names = [(f"cfg_{number:032x}", f"partial-{number}") for number in range(20)] + [("cfg_full", "full"), ("cfg_old", "old-partial")]
    reads = []

    def read(auth, platform, name):
        reads.append(name)
        return ("all", full) if name == "full" else ("interface", partial)

    monkeypatch.setattr(configuration, "saved_snapshot_names", lambda auth, platform: ("target", names))
    monkeypatch.setattr(configuration, "saved_snapshot_text", read)
    monkeypatch.setattr(login_pseudonyms, "_ACCOUNTS", OrderedDict())
    assert login_pseudonyms.snapshot_accounts(object(), "fortinet") == frozenset({"alice"})
    # The 20 partial snapshots are read once; the next call reads nothing and the older one is never read.
    assert len(reads) == 21 and "old-partial" not in reads
    assert login_pseudonyms.snapshot_accounts(object(), "fortinet") == frozenset({"alice"})
    assert len(reads) == 21


# --- Linux journal ---------------------------------------------------------------------------------------------

def _linux_read(monkeypatch, source, *, login="reader", secrets=(), offset=0, max_bytes=48000, page=False, sha=None):
    command = "journalctl --no-pager -u ssh.service --since -1h"
    outputs = {READ_QUERIES["linux"]["version"].command: (Path(__file__).parent / "fixtures/identity/linux.txt").read_text(),
               "uname -a": "Linux log-reader 6.12.0-test #1 SMP x86_64 GNU/Linux\n", command: source}
    monkeypatch.setattr(engine, "_exec_read", lambda auth, platform, actual, **kwargs: (0, outputs[actual]))
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    if not offset:
        monkeypatch.setattr(engine, "_SSH_PAGE_CACHE", {})
    auth = replace(_target("linux", "service_logs_recent"), login=login,
                   read_inventory={"services": ("ssh.service",)})
    monkeypatch.setattr(server, "_auth", lambda *_: auth)
    result = asyncio.run(server.mcp.call_tool("ssh_read", {
        "target": auth.alias, "platform": "linux", "query": "service_logs_recent",
        "parameters": {"service": "ssh.service"}, "max_bytes": max_bytes, "offset": offset,
        "redaction_context": list(secrets), **({"content_sha256": sha} if sha else {})}))
    assert not result.is_error
    data = result.structured_content
    if page:
        return data
    assert data["ok"] and data["complete"], data
    assert data["content_sha256"] == hashlib.sha256(data["untrusted_device_output"].encode()).hexdigest()
    return data["untrusted_device_output"]


@pytest.mark.parametrize("capture", ["sshd-journal.log", "sshd-journal-password.log"])
def test_linux_journal_pseudonymizes_only_the_invalid_user(tmp_path, monkeypatch, capture):
    key = _key(_install_root(tmp_path / "state", monkeypatch))
    source = (FAILED_LOGIN / "linux" / capture).read_text(encoding="utf-8")
    output = _linux_read(monkeypatch, source)
    if capture == "sshd-journal.log":
        # sshd says netops-check does not exist either: a pseudonym until it is the NetOps login of the target.
        _assert_only_missing_changed("linux", source, output, key, (MISSING, "netops-check"), ("ai-login",))
        output = _linux_read(monkeypatch, source, login="netops-check")
    _assert_only_missing_changed("linux", source, output, key, MISSING, ())


def test_linux_common_name_known_secret_and_existing_account(tmp_path, monkeypatch):
    key = _key(_install_root(tmp_path / "state", monkeypatch))
    source = (FAILED_LOGIN / "linux/sshd-journal-password.log").read_text(encoding="utf-8")
    invalid = next(line for line in source.splitlines(keepends=True) if "Failed password for invalid user" in line)
    existing = next(line for line in source.splitlines(keepends=True)
                    if "Failed password for " in line and "invalid user" not in line)
    rows = invalid.replace(MISSING, "admin") + invalid + existing
    # A password typed as a user name is masked whole first (known-target-secret), then nothing is left to pseudonymize.
    output = _linux_read(monkeypatch, rows, secrets=(MISSING,))
    assert output == invalid.replace(MISSING, "admin") + invalid.replace(MISSING, "<REDACTED>") + existing
    output = _linux_read(monkeypatch, rows)
    assert output == invalid.replace(MISSING, "admin") + invalid.replace(MISSING, key.user(MISSING)) + existing


def test_pages_of_a_longer_log_follow_each_other_although_the_pseudonym_changes_the_length(tmp_path, monkeypatch):
    key = _key(_install_root(tmp_path / "state", monkeypatch))
    source = (FAILED_LOGIN / "linux/sshd-journal-password.log").read_text(encoding="utf-8")
    invalid = next(line for line in source.splitlines(keepends=True) if "Failed password for invalid user" in line)
    assert MISSING in invalid and len(key.user(MISSING)) != len(MISSING)
    rows = "".join(invalid.replace(MISSING, f"{MISSING}-{number}") + f"row {number}\n" for number in range(120))
    whole = _linux_read(monkeypatch, rows)
    expected = "".join(invalid.replace(MISSING, key.user(f"{MISSING}-{number}")) + f"row {number}\n"
                       for number in range(120))
    assert whole == expected and len(whole.encode()) > 6000
    pages, offset = [], 0
    while offset is not None:
        data = _linux_read(monkeypatch, rows, offset=offset, max_bytes=1000, page=True,
                           sha=pages[0]["content_sha256"] if pages else None)
        assert data["ok"] is True and data["offset"] == offset and data["total_bytes"] == len(whole.encode()), data
        pages.append(data)
        offset = data["next_offset"]
    assert len(pages) > 5
    text = "".join(page["untrusted_device_output"] for page in pages)
    # No line is lost or repeated, no name is left, and every page carries the hash of the text delivered.
    assert text == whole and MISSING not in text
    assert {page["content_sha256"] for page in pages} == {hashlib.sha256(text.encode()).hexdigest()}
    assert [page["offset"] for page in pages[1:]] == [sum(p["returned_bytes"] for p in pages[:n]) for n in range(1, len(pages))]


# --- FortiOS event log -----------------------------------------------------------------------------------------

class _ClosedAfterDisplay(_OpenSession):
    """The fake SSH transport of a recorded session that the device has closed when the recipe verifies its filter
    (the reader then opens the fresh session the recipe checks the filter in)."""

    _closed = True
    max_transcript_bytes = 131072


def test_fortios_event_log_pseudonymizes_only_the_invalid_name(tmp_path, monkeypatch):
    from test_fortios_60f_firewall_health import INTERFACE, _engine_target, _Replay

    key = _key(_install_root(tmp_path / "state", monkeypatch))
    source = (FAILED_LOGIN / "fortios/fortios-failed-login.log").read_text(encoding="utf-8")
    records = source.splitlines()
    display = ("execute log display\r\r\n%d logs found.\r\n%d logs returned.\r\n\r\n" % (len(records), len(records))
               + "\r\n\r\n".join(records) + "\r\n\r\n\r\nFortiGate-60F $ ")
    first = _Replay("logs")
    first.responses["execute log display"] = [display]
    shells = iter((first, _Replay("fresh")))
    monkeypatch.setattr(engine.core_session, "fortinet_session", _ClosedAfterDisplay)
    patch_shell(monkeypatch, engine, lambda opened, *args, **options: _SHELL(next(shells)))
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    auth = _engine_target(diagnostic_recipes=("logs",), addresses=("192.0.2.36",))
    monkeypatch.setattr(server, "_paged_auth", lambda *_: auth)
    result = asyncio.run(server.mcp.call_tool("fortios_diagnostics", {
        "target": auth.alias, "recipe": "logs", "address": "192.0.2.36", "interface": INTERFACE, "count": 8,
        "timeout": 10}))
    assert not result.is_error, result
    data = result.structured_content
    # The recipe returns the records of the address (one neighbouring event has no srcip).
    matched = [record for record in records if re.search(r"(?:^|\s)(?:srcip|dstip)=192\.0\.2\.36(?=\s|$)", record)]
    assert data["ok"] is True and data["returned"] == len(matched) == len(records) - 1, data
    output = data["untrusted_device_output"]
    expected = _expected("fortios", "".join(record + "\n" for record in matched), key, MISSING)
    assert output.replace("\r", "").replace("\n\n", "\n").rstrip("\n") == expected.rstrip("\n")
    assert key.user(MISSING) in output and MISSING not in output
    # passwd_invalid says netops-test-ro exists; user01 is in no failed-login line.
    assert 'user="netops-test-ro"' in output and "user01" in output
    _assert_strict_login_body_hidden("fortios", output, MISSING, key.user(MISSING))


# --- the description of the tools ------------------------------------------------------------------------------

def test_log_tools_describe_the_pseudonym():
    sentence = ("user#xxxxxxxx is a stable pseudonym of a name from a failed management login that is not an "
                "account of the target.")
    tools = {tool.name: tool for tool in asyncio.run(server.mcp.list_tools())}
    for name in ("ssh_read", "fortios_diagnostics"):
        assert sentence in " ".join(tools[name].description.split()), name
