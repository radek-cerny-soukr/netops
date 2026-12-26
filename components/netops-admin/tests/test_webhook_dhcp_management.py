"""Webhook safeguard (FortiOS 8.0.1+) when the device address is the DHCP lease of an interface.

A FortiGate 80F HA pair (FortiOS 8.0.3 build0253) is managed through the DHCP address of wan1: the
configuration shows "set mode dhcp" and the HA management-ip of the member, never the leased address, which only
`diagnose ip address list` shows (fixtures/fortios_webhook_dhcp, real, anonymized). The safeguard accepts the
interface that holds the device address now when exactly that one interface holds it and it takes its address by
DHCP; everything else is refused as before, PPPoE included: the Fortinet documentation does not show under which
device name `diagnose ip address list` reports a PPPoE address (on the device it can be a ppp<N> device, not the
configured interface), so neither the configured interface nor another device name is trusted for it. The
configuration and the answers are the real ones; the transport is the webhook fake of the other safeguard tests,
and the read under test (`diagnose ip address list`) answers the captured text.
"""
from __future__ import annotations

from netops_core import api as plugin_api
from pathlib import Path

import pytest
from fake_webhook import FakeFortiOSWebhook
from test_execute import request
from test_webhook_safeguard import lines, own_objects, policy, rejected, runtime, webhook_check

from netops_admin import execute, readiness
from netops_core.plugins.ft.plan import fortios
from test_firewall_policy import apply_approved

FIXTURES = Path(__file__).parent / "fixtures" / "fortios_webhook_dhcp"
ADDRESSES = (FIXTURES / "diagnose_ip_address_list.txt").read_text()
LEASE = "192.0.2.206"            # the DHCP address of wan1, the device address of Admin
MANAGEMENT_IP = "192.0.2.204"    # the HA management-ip of the member on wan1


def wan1_lines():
    text = (FIXTURES / "interface_wan1.txt").read_text().splitlines()
    return [line.strip() for line in text[text.index('    edit "wan1"') + 1:text.index("    next")]]


def kufr(address_list=ADDRESSES, interface=None):
    device = FakeFortiOSWebhook()
    device.interface_lines = {"wan1": interface if interface is not None else wan1_lines()}
    device.address_list = address_list
    return device


def dhcp_runtime(tmp_path, device, **fields):
    fields.setdefault("address", LEASE)
    return runtime(tmp_path, device, **fields)


def test_the_fixture_is_the_dhcp_interface_without_the_leased_address():
    assert "set mode dhcp" in wan1_lines() and not any(line.startswith("set ip ") for line in wan1_lines())
    assert fortios.runtime_addresses(ADDRESSES)[:2] == [("wan1", MANAGEMENT_IP), ("wan1", LEASE)]


def test_preview_apply_confirm_and_undo_through_the_dhcp_address(tmp_path):
    device = kufr()
    rt = dhcp_runtime(tmp_path, device)
    req = request(key="netops-fos80fix", changes={"subnet": "192.0.2.10/32", "comment": "test"})
    preview = execute.preview(rt, "lab", req)
    assert preview["result"] == "ready", preview
    record = execute.apply(rt, "lab", req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed" and "netops-fos80fix" in device.addresses
    sent = lines(device)
    assert "set action-type webhook" in sent and "set ipv4-trusthost %s 255.255.255.255" % LEASE in sent
    assert any(line.startswith("set uri ") and LEASE + "/api/v2/cmdb/firewall/address/" in line for line in sent)
    assert own_objects(device) == [] and device.calls == [] and device.address_reads >= 2
    back = execute.undo(rt, record["change_id"], "test cycle")
    assert back["result"] == "confirmed" and "netops-fos80fix" not in device.addresses
    assert own_objects(device) == []


def test_the_safeguard_fires_through_the_dhcp_address(tmp_path, timed_return):
    device = kufr()

    def hook(fake, block):
        if block[0] == "config firewall policy":
            fake.check_unreadable = True
    device.on_apply = hook
    record = apply_approved(dhcp_runtime(tmp_path, device), "lab", policy())
    assert record["result"] == "reverted" and "9001" not in device.policies
    assert device.calls == [("delete", "api/v2/cmdb/firewall/policy/9001", 200)]


def test_doctor_names_the_dhcp_interface(tmp_path):
    device = kufr()
    item = webhook_check(tmp_path, device, address=LEASE)
    assert item["status"] == readiness.OK and LEASE in item["detail"] and "interface wan1" in item["detail"]
    assert device.applied_blocks == [] and device.issued == []


def test_the_management_ip_keeps_the_configuration_path_without_the_runtime_read(tmp_path):
    device = kufr()
    record = apply_approved(dhcp_runtime(tmp_path, device, address=MANAGEMENT_IP), "lab", policy())
    assert record["result"] == "confirmed" and device.address_reads == 0


def held_twice():
    return ADDRESSES + "IP=%s->%s/255.255.255.0 index=6 devname=wan2\n" % (LEASE, LEASE)


def held_on_ppp1():
    # HYPOTHETICAL row shape: the lease moved from wan1 to a ppp device of the same row form
    return "\n".join(line.replace("devname=wan1", "devname=ppp1") if LEASE + "->" in line else line
                     for line in ADDRESSES.splitlines()) + "\n"


@pytest.mark.parametrize("device,expected", [
    (lambda: kufr(address_list=ADDRESSES.replace(LEASE, "192.0.2.207")), "no interface holds that address"),
    (lambda: kufr(address_list=held_twice()), "no interface holds that address"),
    (lambda: kufr(interface=[line for line in wan1_lines() if line != "set mode dhcp"]),
     "no interface holds that address"),
    (lambda: kufr(interface=[line.replace("set mode dhcp", "set mode static") for line in wan1_lines()]),
     "no interface holds that address"),
    # PPPoE stays refused: with the address shown on the configured interface, and on a separate ppp device
    (lambda: kufr(interface=[line.replace("set mode dhcp", "set mode pppoe") for line in wan1_lines()]),
     "no interface holds that address"),
    (lambda: kufr(address_list=held_on_ppp1(),
                  interface=[line.replace("set mode dhcp", "set mode pppoe") for line in wan1_lines()]),
     "no interface holds that address"),
    (lambda: kufr(address_list=ADDRESSES.replace("index=5 devname=wan1", "devname=wan1")),
     "the addresses the interfaces hold cannot be read (diagnose ip address list)"),
    (lambda: kufr(address_list=""), "the addresses the interfaces hold cannot be read (diagnose ip address list)"),
    (lambda: kufr(interface=[line.replace(" https", "") for line in wan1_lines()]),
     "needs https in allowaccess of interface wan1"),
])
def test_an_unproven_dhcp_holder_is_refused_before_any_write(tmp_path, device, expected):
    device = device()
    assert expected in rejected(tmp_path, device, policy(), address=LEASE)
    assert device.applied_blocks == [] and device.issued == [] and "9001" not in device.policies


def test_runtime_addresses_parse_the_real_answer_strictly():
    rows = fortios.runtime_addresses(ADDRESSES)
    assert len(rows) == len(ADDRESSES.splitlines()) and ("root", "127.0.0.1") in rows
    for broken in ("IP=192.0.2.206 devname=wan1\n", "", "Command fail. Return code -61\n"):
        with pytest.raises(plugin_api.Rejected):
            fortios.runtime_addresses(broken)
