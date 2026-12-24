"""Preview, apply, undo and recovery of the inet netops firewall table."""

import base64
import json

import pytest

from fake_linux import FIXTURES, Killed
from netops_admin import access, execute, plugin_host
from netops_admin.errors import Rejected
from test_linux_admin import (DEVICE, NETPLAN, approved, clean, device_writes, enrolled, fake, request, runtime,
                              undo_change as undo)

lx_reads = plugin_host.lx_layer("adapter.reads")
linux_admin = plugin_host.lx_layer("adapter.linux_admin")
linux_firewall = plugin_host.lx_layer("plan.linux_firewall")
FIREWALL = linux_firewall.TABLE
RULE = {"source": "192.0.2.0/24", "destination": "203.0.113.9", "protocol": "tcp", "port": 443, "verdict": "accept"}


@pytest.fixture(autouse=True)
def firewall_entry(request):
    """The check account of these tests has the sudo entry of the firewall beside the one of netplan."""
    if "fake" in request.fixturenames:
        request.getfixturevalue("fake").update(check_sudo=[linux_admin.CHECK_SUDO_ENTRY, linux_admin.CHECK_NFT_ENTRY])


def test_apply_requires_approved_hash(runtime):
    with pytest.raises(Rejected) as exc:
        execute.apply(runtime, DEVICE, request(FIREWALL, "create", "web", RULE))
    assert exc.value.reason_codes == ["linux_preview_required"]


def test_nft_json_from_ubuntu():
    captured = linux_firewall.parse_table((FIXTURES / "nft-list-netops.json").read_text())
    assert captured == {"web": linux_firewall.rule(RULE), "z-dns": {
        "source": "2001:db8:1::/64", "destination": "2001:db8:2::1/128", "protocol": "udp", "port": 53,
        "verdict": "drop"}}
    assert linux_firewall.parse_file(linux_firewall.render(captured)) == captured


def test_firewall_only_changes_own_table_and_undo(runtime, fake):
    fake.update(other_table={"foreign": "preserve"})
    created = approved(runtime, request(FIREWALL, "create", "web", RULE))
    assert created["result"] == "confirmed"
    assert linux_firewall.parse_file(fake.read(linux_firewall.FILE)) == fake.state["nft"]
    assert linux_firewall.LIST in fake.check_log
    assert any("netops-nft-check" in cmd for cmd in fake.log)
    assert not any("flush" in cmd for cmd in fake.log)
    assert undo(runtime, created, "web")["result"] == "confirmed"
    assert fake.state["nft"] == {} and fake.read(linux_firewall.FILE) is None
    assert fake.state["other_table"] == {"foreign": "preserve"}
    clean(fake)


@pytest.mark.parametrize("source", ("203.0.113.50", "203.0.113.51", "203.0.113.0/24"))
def test_firewall_refuses_drop_covering_either_management_peer(runtime, fake, source):
    with pytest.raises(Rejected) as exc:
        execute.preview(runtime, DEVICE, request(FIREWALL, "create", "block", dict(RULE, source=source, port=22,
                                                                                 verdict="drop"), endpoint_impact="block"))
    assert exc.value.reason_codes == ["linux_nft_management"]
    clean(fake)


def test_firewall_rejects_foreign_live_change_before_undo(runtime, fake):
    record = approved(runtime, request(FIREWALL, "create", "web", RULE))
    fake.update(nft={"web": linux_firewall.rule(dict(RULE, port=8443))})
    with pytest.raises(Rejected) as exc:
        execute.preview_undo(runtime, record["change_id"], "return", endpoint_impact="web")
    assert exc.value.reason_codes == ["linux_nft_foreign"]


def test_verification_failure_uses_safeguard(runtime, fake):
    fake.update(nft_check_failed=True)
    result = approved(runtime, request(FIREWALL, "create", "web", RULE))
    assert result["result"] == "reverted" and result["reason_codes"] == ["linux_verification_failed"]
    assert "testuser" not in fake.state.get("accounts", {}) and not fake.state.get("nft")
    clean(fake)


def test_the_check_account_reads_the_table_only_through_its_entry(runtime, fake):
    created = approved(runtime, request(FIREWALL, "create", "web", RULE))
    assert created["result"] == "confirmed" and undo(runtime, created, "web")["result"] == "confirmed"
    fake.update(check_sudo=[linux_admin.CHECK_SUDO_ENTRY])
    fake.log.clear()
    with pytest.raises(Rejected) as exc:
        execute.preview(runtime, DEVICE, request(FIREWALL, "create", "web", RULE, request_id="without-the-entry"))
    assert exc.value.reason_codes == ["linux_nft_read_failed"]
    assert device_writes(fake) == [] and not fake.state.get("nft")


def test_sigkill_leaves_safeguard_to_restore_before_recover(runtime, fake):
    fake.kill_after = r"netops-write [0-9a-f]+ /etc/nftables.d/netops.nft"
    with pytest.raises(Killed):
        approved(runtime, request(FIREWALL, "create", "web", RULE))
    fake.advance(200)
    recovered = execute.recover(runtime, DEVICE)
    assert len(recovered) == 1 and recovered[0]["result"] == "reverted"
    assert "testuser" not in fake.state.get("accounts", {}) and not fake.state.get("nft")
    clean(fake)


@pytest.mark.parametrize("setting,code", [("nft_invalid", "linux_nft_invalid"), ("nft_boot_unverified", "linux_nft_boot_unverified")])
def test_firewall_preflight_failure_refuses_without_write(runtime, fake, setting, code):
    fake.update(**{setting: True})
    with pytest.raises(Rejected) as exc:
        execute.preview(runtime, DEVICE, request(FIREWALL, "create", "web", RULE))
    assert exc.value.reason_codes == [code]
    clean(fake)


@pytest.mark.parametrize(("fault", "code"), [
    ("file", "linux_dropin_foreign"), ("live", "linux_nft_foreign"), ("session", "linux_management_unknown"),
])
def test_firewall_refuses_unreadable_file_table_or_session(runtime, fake, monkeypatch, fault, code):
    if fault == "file":
        path = fake.path(linux_firewall.FILE)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"\xff")

    def corrupted_reply(address, port, login, credential, host_key_line, query, **options):
        result = fake.run_command(address, port, login, credential, host_key_line, query, **options)
        if fault == "live" and query == linux_firewall.LIST:
            fixture = json.loads((FIXTURES / "nft-list-netops.json").read_text())
            fixture["nftables"][0]["metainfo"]["json_schema_version"] = 0
            result.rc = 0
            result.stdout = json.dumps(fixture).encode()
        if fault == "session" and query == lx_reads.SESSION:
            result.stdout = result.stdout.rsplit(b" ", 1)[0] + b" 65536\n"
        return result

    monkeypatch.setattr(access.ssh, "run_command", corrupted_reply)
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request(FIREWALL, "create", "web", RULE))
    assert refused.value.reason_codes == [code]
    assert device_writes(fake) == []
    clean(fake)


@pytest.mark.parametrize(("path", "item"), [
    (NETPLAN, request("ip-address", "create", "eth1:192.0.2.20/24")),
    (linux_firewall.FILE, request(FIREWALL, "create", "web", RULE)),
])
def test_unreadable_drop_in_digest_cannot_confirm_a_write(runtime, fake, monkeypatch, path, item):
    check_file = linux_admin.check_file_command(path)

    def truncated_digest(address, port, login, credential, host_key_line, query, **options):
        result = fake.run_command(address, port, login, credential, host_key_line, query, **options)
        if query == check_file and fake.read(path) is not None:
            result.stdout = result.stdout[:10]
        return result

    monkeypatch.setattr(access.ssh, "run_command", truncated_digest)
    result = approved(runtime, item)

    assert result["result"] == "reverted" and result["reason_codes"] == ["linux_verification_failed"]
    assert fake.read(path) is None
    clean(fake)


def test_failed_firewall_verify_restores_previous_nonempty_table(runtime, fake):
    assert approved(runtime, request(FIREWALL, "create", "web", RULE))["result"] == "confirmed"
    previous_file = fake.read(linux_firewall.FILE)
    previous_table = fake.state["nft"]
    fake.update(nft_check_missing_rule="new")
    result = approved(runtime, request(FIREWALL, "create", "new", dict(RULE, port=444)))
    assert result["result"] == "reverted"
    assert fake.state["nft"] == previous_table and fake.read(linux_firewall.FILE) == previous_file
    clean(fake)


@pytest.mark.parametrize("source", (17, "fe80::1%scope", "0.0.0.0/0"))
def test_firewall_rejects_noncanonical_selectors(runtime, source):
    with pytest.raises(Rejected) as exc:
        execute.preview(runtime, DEVICE, request(FIREWALL, "create", "web", dict(RULE, source=source)))
    assert exc.value.reason_codes == ["linux_request_invalid"]


def test_the_nftables_write_is_the_rendered_ruleset_not_json(runtime, fake):
    record = approved(runtime, request(FIREWALL, "create", "web", RULE))
    assert record["result"] == "confirmed"
    data = fake.read(linux_firewall.FILE)
    assert data == base64.b64decode(record["linux_change"]["after"]) == linux_firewall.render(fake.state["nft"])
    assert not data.lstrip().startswith(b"{")
    undo(runtime, record, "web")
    clean(fake)
