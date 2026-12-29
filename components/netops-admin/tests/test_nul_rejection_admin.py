"""CVE-2026-116566: Admin rejects control characters in execution, backup and notification targets."""

from __future__ import annotations

import json
import sys
from contextlib import contextmanager
from unittest.mock import Mock

import pytest

from netops_admin import backup, cli, notify, plugin_host
from netops_admin.access import DeviceAccess
from netops_admin.config import load_config
from netops_admin.errors import Rejected

backup_ios = plugin_host.cisco_layer("adapter.backup_ios")
backup_nxos = plugin_host.cisco_layer("adapter.backup_nxos")
backup_xe = plugin_host.cisco_layer("adapter.backup_xe")

backup_eos = plugin_host.family_layer("eos", "adapter.backup_eos")
backup_junos = plugin_host.family_layer("junos", "adapter.backup_junos")

backup_exos = plugin_host.xt_layer("adapter.backup_exos")

NETWORK_EVENTS = ("socket.getaddrinfo", "socket.gethostbyname", "socket.connect")
_WATCHERS = []


def _record(event, arguments):
    if _WATCHERS and event in NETWORK_EVENTS:
        _WATCHERS[-1].append((event, arguments[:2]))


sys.addaudithook(_record)


@contextmanager
def network_watch():
    seen = []
    _WATCHERS.append(seen)
    try:
        yield seen
    finally:
        _WATCHERS.remove(seen)


HOSTILE_HOSTS = ("fw\x00.attacker.invalid", "192.0.2.1\x00", "fw\x1b.example.invalid", "fw\u200e.example.invalid")


def write(tmp_path, notify_section=None, **device):
    body = {"platform": "fortios", "address": "192.0.2.1", "host_key_fingerprint": "SHA256:" + "A" * 43,
            "vault": "/etc/netops-admin/vault.json", "credential": "rw", "check_credential": "ro"}
    body.update(device)
    document = {"version": 1, "state_dir": "/var/lib/a", "audit_file": "/var/lib/a/audit.jsonl",
                "devices": {"fw-lab": body}}
    if notify_section is not None:
        document["notify"] = notify_section
    path = tmp_path / "admin.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def refused(path):
    with network_watch() as seen, pytest.raises(Rejected) as caught:
        load_config(path)
    assert seen == []
    return caught.value


@pytest.mark.parametrize("address", HOSTILE_HOSTS)
def test_a_device_address_with_a_control_character_is_refused(tmp_path, address):
    error = refused(write(tmp_path, address=address))
    assert "device fw-lab address must not contain" in error.reasons[0]
    assert error.diagnostic == ("config.devices[].address", "control-character")


@pytest.mark.parametrize("address", HOSTILE_HOSTS)
def test_a_check_address_with_a_control_character_is_refused(tmp_path, address):
    error = refused(write(tmp_path, check_address=address))
    assert "device fw-lab check_address must not contain" in error.reasons[0]
    assert error.diagnostic == ("config.devices[].check_address", "control-character")


@pytest.mark.parametrize("command", ("preview", "apply"))
@pytest.mark.parametrize("field", ("address", "check_address"))
def test_admin_execution_refuses_nul_before_building_the_runtime(tmp_path, monkeypatch, capsys, command, field):
    runtime = Mock(side_effect=AssertionError("must reject before dispatching the operation"))
    monkeypatch.setattr(cli, "build_runtime", runtime)
    config = write(tmp_path, **{field: "fw.example.invalid\x00"})
    with network_watch() as seen:
        result = cli.main([command, "--config", str(config), "--device", "fw-lab",
                           "--request", str(tmp_path / "request.json")])
    assert result == cli.EXIT_REJECTED
    assert f"device fw-lab {field} must not contain" in json.loads(capsys.readouterr().out)["reasons"][0]
    runtime.assert_not_called()
    assert seen == []


@pytest.mark.parametrize("module", (backup, backup_eos, backup_exos, backup_ios, backup_junos, backup_nxos, backup_xe),
                         ids=("fortios", "eos", "exos", "ios", "junos", "nxos", "ios-xe"))
def test_backup_rejects_nul_in_host_before_transport(tmp_path, module):
    destination = tmp_path / "backups"
    destination.mkdir(mode=0o700)
    port, pin = (443, "a" * 64) if module is backup else (22, "SHA256:" + "A" * 43)
    platform_args = ("primary.cfg",) if module is backup_exos else ()
    transport = {"scan": cli.hostkey.scan, "run_command": cli.ssh.run_command} if module is backup_junos else {}
    host = "device.example.invalid"
    with network_watch() as seen:
        plan = module.run(host, port, "operator", pin, *platform_args, destination, 1, None, **transport)
        with pytest.raises(Rejected) as caught:
            module.run(host + "\x00", port, "operator", pin, *platform_args, destination, 1, plan["plan_sha256"],
                       **transport)
    assert plan["result"] == "ready"
    assert caught.value.reason_codes == ["backup_request_invalid"]
    assert seen == []


@pytest.mark.parametrize("address", (None, 3232235777, ["192.0.2.1"], "", "  "))
def test_a_device_address_must_be_a_non_empty_string(tmp_path, address):
    path = write(tmp_path)
    document = json.loads(path.read_text(encoding="utf-8"))
    document["devices"]["fw-lab"]["address"] = address
    path.write_text(json.dumps(document), encoding="utf-8")
    error = refused(path)
    assert "device fw-lab address must be a non-empty string" in error.reasons[0]


@pytest.mark.parametrize("server", ("https://ntfy\x00.attacker.invalid", "https://ntfy.example.invalid\x00/",
                                    "https://ntfy.example.invalid\r\nX-Injected: 1"))
def test_a_notify_server_with_a_control_character_is_refused(tmp_path, server):
    error = refused(write(tmp_path, notify_section={"server": server, "topic_file": "/etc/netops-admin/topic.env"}))
    assert "notify server must not contain" in error.reasons[0]
    assert error.diagnostic == ("config.notify.server", "control-character")


@pytest.mark.parametrize("server", (443, None, ["https://ntfy.example.invalid"]))
def test_a_notify_server_must_be_a_string(tmp_path, server):
    error = refused(write(tmp_path, notify_section={"server": server, "topic_file": "/etc/netops-admin/topic.env"}))
    assert "notify server must be a non-empty string" in error.reasons[0]


def test_clean_values_still_load(tmp_path):
    config = load_config(write(tmp_path, notify_section={"server": "https://ntfy.example.invalid",
                                                         "topic_file": "/etc/netops-admin/topic.env"},
                               address="fw.example.invalid", check_address="192.0.2.2"))
    device = config.devices["fw-lab"]
    assert (device.address, device.check_address) == ("fw.example.invalid", "192.0.2.2")
    assert config.notify.server == "https://ntfy.example.invalid"


def test_the_ntfy_sender_never_starts_for_a_url_with_a_control_character(tmp_path, monkeypatch):
    topic = tmp_path / "topic.env"
    topic.write_text("NTFY_TOPIC=abcdefgh_12345\n")
    started = []
    monkeypatch.setattr(notify.subprocess, "run", lambda *args, **kwargs: started.append(args))
    sender = notify.NtfyNotifier("https://ntfy\x00.attacker.invalid", str(topic), 1)
    with network_watch() as seen:
        assert sender({"device": "lab", "result": "confirmed"}) == "failed"
    assert started == [] and seen == []


def test_the_sender_process_refuses_a_url_with_a_null_byte_before_resolving():
    payload = {"url": "https://ntfy\x00.attacker.invalid/abcdefgh_12345", "body": "b", "title": "t",
               "priority": "3", "timeout": 1, "strict": True}
    with network_watch() as seen:
        assert notify._send(payload) == "failed"
    assert seen == []


def test_the_sender_process_resolves_a_clean_url(monkeypatch):
    # Control: the same watch sees the resolver call for a clean URL (nothing listens on port 1).
    for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    payload = {"url": "https://127.0.0.1:1/abcdefgh_12345", "body": "b", "title": "t",
               "priority": "3", "timeout": 1, "strict": True}
    with network_watch() as seen:
        assert notify._send(payload) == "failed"
    assert ("socket.getaddrinfo", ("127.0.0.1", 1)) in seen


@pytest.mark.parametrize("address", HOSTILE_HOSTS)
def test_ssh_destination_resolution_refuses_a_control_character(address):
    with network_watch() as seen, pytest.raises(OSError):
        DeviceAccess.resolve_addresses(None, address)
    assert seen == []


def test_ssh_destination_resolution_of_a_literal_reaches_the_resolver():
    with network_watch() as seen:
        assert DeviceAccess.resolve_addresses(None, "127.0.0.1") == {"127.0.0.1"}
    assert ("socket.getaddrinfo", ("127.0.0.1", None)) in seen
