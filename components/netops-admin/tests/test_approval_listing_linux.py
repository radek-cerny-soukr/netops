"""The approval listing of the native Linux families never holds a secret of the host configuration."""
from __future__ import annotations

import json

import pytest

pytest.importorskip("fastmcp")

from fake_linux_network import native_reload  # noqa: E402
from netops_admin import execute, mcp_server, plugin_host, public_output  # noqa: E402
from netops_admin.errors import Rejected  # noqa: E402
from netops_admin.request import parse_request  # noqa: E402

from test_admin_approval import enforced  # noqa: E402,F401
from test_approval_listing import SECRET, listed, request_body, stored_previews  # noqa: E402,F401
from test_linux_native_network import (  # noqa: E402,F401
    ADDRESS, DEVICE, PVE_SYNTAX_WARNING, VLAN, enrolled, native, request)
from test_mcp_server import call  # noqa: E402

linux_network = plugin_host.lx_layer("plan.linux_network")

# derived from the measured form of NEW_WARNING: ifupdown2 quotes the value of any interface of the host
SECRET_WARNING = 'warning: wlan0: wpa-psk: invalid value "%s": valid attribute value: text\n' % SECRET


@pytest.mark.parametrize("native", ["ifupdown2"], indirect=True)
def test_a_tolerated_ifupdown2_warning_lists_no_value(native, listed, tmp_path):  # noqa: F811
    runtime, fake, _backend = native
    fake.update(syntax_rc=1, syntax_err=PVE_SYNTAX_WARNING + SECRET_WARNING)
    body = request_body(DEVICE, request("ip-address", "create", ADDRESS))
    answer, summary = listed(runtime, "admin_preview", body)
    assert SECRET not in json.dumps(answer) and SECRET not in stored_previews(runtime)
    assert summary["firmware"] == answer["plan"]["firmware"] == "proxmox-ve 9.3.1"
    assert summary["firmware_support"]["model"] == answer["plan"]["network_manager"] == "ifupdown2"
    shown = [PVE_SYNTAX_WARNING.strip(), "warning: wlan0: wpa-psk: <REDACTED>"]
    assert summary["reload"][0] == summary["restore_reload"][0] == linux_network.ifupdown_syntax(shown)
    assert [line.removeprefix(linux_network.TOLERATED) for line in summary["prechecks"][-2:]] == shown
    # the hash still binds the exact plan: the approved change is applied and passes the exact warnings
    record = execute.apply(runtime, DEVICE, parse_request(json.dumps(body).encode()),
                           expected_plan_sha256=answer["plan_sha256"])
    assert record["result"] == "confirmed", record.get("reason_codes")
    # each warning is journaled as its own step without the value; two warnings used to end as linux_session_lost
    assert [step["detail"] for step in record["steps"] if step["step"] == "linux_reload_warnings"] == shown
    assert record["linux_transaction"]["warnings"] == shown
    assert SECRET not in json.dumps(record["plan"])
    # the journal keeps the exact commands for the return; the operator output of apply and status masks them
    assert SECRET in json.dumps(record["linux_change"]) and SECRET in json.dumps(record["linux_transaction"])
    for document in (record, [record], runtime.store.operation(record["change_id"])):
        assert SECRET not in json.dumps(public_output.response(document))
    printed = public_output.response(record)
    assert printed["linux_change"]["reload"] == printed["plan"]["reload"] == answer["plan"]["reload"]
    assert printed["linux_transaction"]["restore_reload"] == answer["plan"]["restore_reload"]
    assert SECRET not in (tmp_path / "audit" / "audit.jsonl").read_text()


@pytest.mark.parametrize("line", [
    "warning: wg0: private-key %s" % SECRET, "warning: %s" % SECRET,
    'warning: wlan0: wpa-psk: value of out range "%s": valid attribute range: 8-63' % SECRET])
def test_another_warning_form_shows_no_value(line):
    assert SECRET not in linux_network.public_warning(line)


def test_only_the_values_of_a_syntax_check_are_masked():
    exact = linux_network.ifupdown_syntax([SECRET_WARNING.strip(), PVE_SYNTAX_WARNING.strip()])
    shown = linux_network.ifupdown_syntax(["warning: wlan0: wpa-psk: <REDACTED>", PVE_SYNTAX_WARNING.strip()])
    assert linux_network.public_command(exact) == linux_network.public_command(shown) == shown
    for command in (linux_network.ifupdown_syntax(), "ifreload -a -X '^(?!(?:vmbr0)$)'", "networkctl reload"):
        assert linux_network.public_command(command) == command
    # a syntax check in another form is not shown at all
    assert SECRET not in linux_network.public_command(exact + " # changed")


def numeric_warning(value):
    """A numeric Wi-Fi password in the measured form of bridge-fd (derived, not captured)."""
    return 'warning: wlan0: wpa-psk: value of out range "%s": valid attribute range: 8-63\n' % value


@pytest.mark.parametrize("native", ["ifupdown2"], indirect=True)
def test_a_numeric_wifi_password_is_not_listed(native, listed):  # noqa: F811
    runtime, fake, _backend = native
    fake.update(syntax_rc=1, syntax_err=PVE_SYNTAX_WARNING + numeric_warning("48151623"))
    answer, summary = listed(runtime, "admin_preview", request_body(DEVICE, request("ip-address", "create", ADDRESS)))
    assert "48151623" not in json.dumps(answer) and "48151623" not in stored_previews(runtime)
    # the measured attribute keeps its number
    assert [line.removeprefix(linux_network.TOLERATED) for line in summary["prechecks"][-2:]] == [
        PVE_SYNTAX_WARNING.strip(), "warning: wlan0: wpa-psk: <REDACTED>"]


@pytest.mark.parametrize("native", ["ifupdown2"], indirect=True)
def test_a_change_of_a_masked_value_only_is_plan_changed(native, listed):  # noqa: F811
    runtime, fake, _backend = native
    body = request_body(DEVICE, request("ip-address", "create", ADDRESS))
    fake.update(syntax_rc=1, syntax_err=SECRET_WARNING)
    answer, _summary = listed(runtime, "admin_preview", body)
    fake.update(syntax_rc=1, syntax_err=SECRET_WARNING.replace(SECRET, SECRET + "8"))
    again = call("admin_preview", {**body, "request_id": "req-listing-0002"})
    assert again["plan"]["reload"] == answer["plan"]["reload"]  # both previews show the same text
    with pytest.raises(Rejected) as exc:
        execute.apply(runtime, DEVICE, parse_request(json.dumps(body).encode()),
                      expected_plan_sha256=answer["plan_sha256"])
    assert exc.value.reason_codes == ["plan_changed"]
    assert fake.read(answer["plan"]["file"]) is None


def test_native_files_of_others_are_not_listed(native, listed):  # noqa: F811
    runtime, fake, backend = native
    if backend == "networkd":
        fake.path("/etc/systemd/network/30-wg0.netdev").write_text(
            "[NetDev]\nName=wg0\nKind=wireguard\n[WireGuard]\nPrivateKey=%s\n" % SECRET)
    else:
        path = fake.path("/etc/network/interfaces")
        path.write_text(path.read_text() + "iface wlan0 inet manual\n    wpa-psk %s\n" % SECRET)
    native_reload(fake.root, backend)
    answer, summary = listed(runtime, "admin_preview", request_body(DEVICE, request("vlan", "create", VLAN)))
    if backend == "networkd":
        assert summary["extra_files"]
    assert SECRET not in json.dumps(answer) and SECRET not in stored_previews(runtime)


def test_an_own_native_file_with_a_key_is_refused(native, enforced, monkeypatch):  # noqa: F811
    runtime, fake, backend = native
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    body = request_body(DEVICE, request("ip-address", "create", ADDRESS))
    path = fake.path(call("admin_preview", body)["plan"]["file"])
    for stored in (runtime.store.root / "approvals").glob("*.json"):
        stored.unlink()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("# NetOps Admin drop-in\n# NetOps objects: {}\n[WireGuard]\nPrivateKey=%s\n" % SECRET)
    answer = call("admin_preview", body)
    assert answer["result"] == "rejected" and SECRET not in json.dumps(answer)
    assert stored_previews(runtime) == ""
