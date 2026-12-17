"""FortiOS planning profiles shipped as plugin resources."""

import json
from hashlib import sha256
from importlib.resources import files

# Admin 1.0.23: filename -> (table, SHA-256 of the original file bytes).
EXPECTED = {
    "fortios-admin-trusthost.json": (
        "system admin",
        "913118edadebc37acf62b09cd4cd35601a1a035d442dd4f40f3875f957b6b006",
    ),
    "fortios-dhcp-ip-range.json": (
        "system dhcp server/ip-range",
        "7e114380d0a8ab592ac8078edaaae388b34b4b65ed7cc12452dd2c001d17f9a0",
    ),
    "fortios-dhcp-reservation.json": (
        "system dhcp server/reserved-address",
        "edade096e7f61dfcd0ea88f15096891bdcda1430dd84cdf8eebcf4d146c49758",
    ),
    "fortios-dhcp-server.json": (
        "system dhcp server",
        "a112b3077b86161ecb95c26be13e00418f413023aefb6b9e50f7df89d9a94fc5",
    ),
    "fortios-dns-entry.json": (
        "system dns-database/dns-entry",
        "8afe826ab6e11a5eb72b2fad4a5f1bab11e01e0cba4777d2d540bd0118f3acb7",
    ),
    "fortios-firewall-address.json": (
        "firewall address",
        "6ae36d063f20df9c0616a14c415ddbd33d48af9064791340296b197aa6c2af42",
    ),
    "fortios-firewall-address6.json": (
        "firewall address6",
        "68816e15352294ca3bfaa57adc1adabcb8fb057cffd3965bcfd089fe685534fa",
    ),
    "fortios-firewall-addrgrp.json": (
        "firewall addrgrp",
        "7648d20a1d89a9e8c3915ab3c31a5eea31ded19f04564dbf09f78c1191edd931",
    ),
    "fortios-firewall-addrgrp6.json": (
        "firewall addrgrp6",
        "d5f3a13dd37aa62799df92541c231b3799a913ce13317e93388ba5932bb6f17d",
    ),
    "fortios-firewall-ippool.json": (
        "firewall ippool",
        "1a32f226ddeaf40defed833b851937ab22d802cc1b14bc5558cd2015ae46e678",
    ),
    "fortios-firewall-policy.json": (
        "firewall policy",
        "269e58ed80cc3bfb1ca07603f56b5e87ab13b33e567b547fbe736e0ca5baf9a9",
    ),
    "fortios-firewall-service-custom.json": (
        "firewall service custom",
        "2d49472d69136097ec2ecabdf5a63a79c01d12c2591fa00377fb38b4682d1395",
    ),
    "fortios-firewall-service-group.json": (
        "firewall service group",
        "c05c17a02bf464ee25d5074cb09b74963100a58b46b52b713d9d509e9ad04617",
    ),
    "fortios-firewall-vip.json": (
        "firewall vip",
        "0e221c5e33eb215352f44aea31488435250e13a2ae91602cd13b0bd0fa6eacd8",
    ),
    "fortios-ipsec-phase2-interface.json": (
        "vpn ipsec phase2-interface",
        "ab954f47cca31cc12142efa6d44ccabf4df216c5c78898d963220e8fafac6097",
    ),
    "fortios-managed-switch-port.json": (
        "switch-controller managed-switch/ports",
        "f17f1559ba0f62bcb81e31bcad7319e06014aeb882743cc7408cad5612967a16",
    ),
    "fortios-poe-cycle.json": (
        "poe-cycle",
        "76fbe6b7d118c28fa731a8438c0644bddf283442fa39fa6aa6fb6e60b9a095ae",
    ),
    "fortios-port-bounce.json": (
        "port-bounce",
        "56679741636c41b495748cc2b05ba074f28e0a8ccb72727ed04f9bf70994d4d8",
    ),
    "fortios-router-static.json": (
        "router static",
        "3dc6f0df9d8c2e3e928efa9b1b68036d2263148d2c2944debaa5b4206d8f4023",
    ),
    "fortios-router-static6.json": (
        "router static6",
        "e3574e433c5a2d7c0bdec8b4460bfc333e1d250377768638ba5a766ac082f378",
    ),
    "fortios-schedule-onetime.json": (
        "firewall schedule onetime",
        "15ee2043a14095a7ab47c9e6184332bab872fa71e86883833a9c331739f35a40",
    ),
    "fortios-schedule-recurring.json": (
        "firewall schedule recurring",
        "bb83510cb2698ec835205cc24dc6b5eacc80c1c7fe722552bf2b0a8754243e17",
    ),
    "fortios-sdwan-health-check.json": (
        "system sdwan/health-check",
        "6ea2b2c133ae7bc2b13b712ab605fa719b288e16371e795b51ac278158150a3b",
    ),
    "fortios-sdwan-members.json": (
        "system sdwan/members",
        "d37f99362fba0c9043e4d03eb3d7495cc3fefeffb8ae3eb742a1d36766573a93",
    ),
    "fortios-sdwan-service.json": (
        "system sdwan/service",
        "f93715a91fb77df063a01e34075ad9d905333b4b7e73e0f5316313dc6410c6ba",
    ),
    "fortios-syslogd-setting.json": (
        "log syslogd setting",
        "2e5b6b0838276b9e5e5ce91a7ad12309fcf1c161fb41e4576f51aab57d2ac2ab",
    ),
    "fortios-system-accprofile.json": (
        "system accprofile",
        "f910040ae08a332f0cb15d674822c59ba9c55a221ab31e3b1b17ef88ff0328a0",
    ),
    "fortios-system-api-user.json": (
        "system api-user",
        "1634aa0e541b0e2b53e6ae459e9632ea8412d2ad2afb7ed88b60f7b54b496e59",
    ),
    "fortios-system-dns.json": (
        "system dns",
        "81a380845e4c18f23bf6e678db78529fd64cecd00d5041b3604162478ffed590",
    ),
    "fortios-system-interface.json": (
        "system interface",
        "5a7c76629ef95c7e2d10e069b08a002fe0e1499d8a5dd32bb976c29b0b351591",
    ),
    "fortios-system-snmp-community.json": (
        "system snmp community",
        "e60060fd9f727fb34d851c8a42cc524a31dda9b3a9f303f6a23e9c2fe5b0d141",
    ),
    "fortios-system-snmp-sysinfo.json": (
        "system snmp sysinfo",
        "90b47d08d0bc0c6249578e60441f0c33b7255896138acdf1159a60e810041b04",
    ),
    "fortios-system-snmp-user.json": (
        "system snmp user",
        "d0337f28e7b4dddb1381255879370b65b78581b94ae2707c536470f38880d42d",
    ),
    "fortios-user-group.json": (
        "user group",
        "7863cb946fb99dacfc7c9fde882b0e0ed26dddfc1e56d5ee4ede9481d6a6ac54",
    ),
    "fortios-user-local.json": (
        "user local",
        "afcdb508000c1a9a678d859d383a64260c90b21bd24aae729faee7a4f60039d3",
    ),
    "fortios-vpn-ipsec-phase1-interface.json": (
        "vpn ipsec phase1-interface",
        "236ccf2307f732423e9071121759475331129533f2e6c4c0a4bc5d5f626920d6",
    ),
    "fortios-webfilter-urlfilter-entries.json": (
        "webfilter urlfilter/entries",
        "35041db2e1a71dff48f4fc11358758919434c6b806eb048fddc248ca137b03ec",
    ),
    "fortios-wireless-controller-vap.json": (
        "wireless-controller vap",
        "1861de2794cb6d62504d4081d9011d7c3e1bf50f258a68f119ca1af52cdd3791",
    ),
    "fortios-wireless-controller-wtp-profile.json": (
        "wireless-controller wtp-profile",
        "b5b95ff7f7b9a7817878547fbac4c1d4244f2819f80331b61316cf4042095606",
    ),
    "fortios-wireless-controller-wtp.json": (
        "wireless-controller wtp",
        "d02ed77b84a2fe2a52ff3d4ce9cce847fd1b28ec0844803accc27cff241483b9",
    ),
}


def test_fortios_profile_inventory():
    directory = files("netops_core.plugins.ft.plan") / "profiles"
    profiles = {
        entry.name: entry
        for entry in directory.iterdir()
        if entry.name.startswith("fortios-") and entry.name.endswith(".json")
    }
    assert profiles.keys() == EXPECTED.keys()
    for name, (table, digest) in EXPECTED.items():
        data = profiles[name].read_bytes()
        profile = json.loads(data)
        assert profile["platform"] == "fortios", name
        assert profile["table"] == table, name
        assert sha256(data).hexdigest() == digest, name
