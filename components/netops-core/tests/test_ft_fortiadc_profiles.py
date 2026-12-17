"""FortiADC planning profiles shipped as plugin resources."""

import json
from hashlib import sha256
from importlib.resources import files

# Admin 1.0.23: filename -> (table, SHA-256 of the original file bytes).
EXPECTED = {
    "fortiadc-certificate-member.json": (
        "system certificate local_cert_group/group_member",
        "f4945627f28ef84c6e113e309e520dd9997d32badaad598eedd040fff8d03492",
    ),
    "fortiadc-dns.json": (
        "system dns",
        "cb046e69bfb3db21702495a76c2b13f5a2f099ae3b498005dc6e29b48153e404",
    ),
    "fortiadc-health-check.json": (
        "system health-check",
        "515b97507e243eb6b2b5179fd4fc7343d660aede7d98be2d7d971236f1542f6f",
    ),
    "fortiadc-interface.json": (
        "system interface",
        "cf917605d4f830da910efc870185c0965753e0d72ff592a056ba8c4e8c0477c9",
    ),
    "fortiadc-ntp.json": (
        "system time ntp",
        "4e9a99e2f573c82671e7058f50223e68e5f239a4a54a6d5acf5e61a3fc8b3370",
    ),
    "fortiadc-pool-member.json": (
        "load-balance pool/pool_member",
        "8a41720660bda099056cb2fbb6f3fc88985b0d776825f5a930b3c4ce65ec9085",
    ),
    "fortiadc-pool.json": (
        "load-balance pool",
        "94413eaa196d9440f8645056d6464231dba9bf8b747131e1e5f324c7ed6e7145",
    ),
    "fortiadc-real-server.json": (
        "load-balance real-server",
        "491ea5f236efddbf63e37888bf77d9ba17cc14dc533edb632489899450be54bf",
    ),
    "fortiadc-snmp-lifecycle.json": (
        "system snmp user/lifecycle",
        "922f54c53ab97439a4eb6fe3ebcbb98b3cf4ff20340911dbb9a8dc2aeea0d9d6",
    ),
    "fortiadc-snmp-user.json": (
        "system snmp user",
        "6f4e4061002d0edcfab9a08e76ef774fd8b32085c2c5178719c5708a2c5219cc",
    ),
    "fortiadc-static-route.json": (
        "router static",
        "294b6ebfead6200b5ca76260c5b95ed7465c4cd4273fc6c691190992297c124e",
    ),
    "fortiadc-syslog.json": (
        "log setting global_remote",
        "9cbee9ace8091b0ef3c93afab15a1f907ff726d81080c86cf4df70b307f6cce5",
    ),
    "fortiadc-virtual-server-rollout.json": (
        "load-balance virtual-server/rollout",
        "3d45d23980cbd16c0264e2c41de411fe02f0569288159331eea7a5bfb2d500be",
    ),
    "fortiadc-virtual-server.json": (
        "load-balance virtual-server",
        "fb66e61bd969fd562dd820bb767fb71e51ea7281c5e879c564ddbd1da3a8a65f",
    ),
}


def test_fortiadc_profile_tables():
    directory = files("netops_core.plugins.ft.plan") / "profiles"
    profiles = {
        entry.name: entry
        for entry in directory.iterdir()
        if entry.name.startswith("fortiadc-") and entry.name.endswith(".json")
    }
    assert profiles.keys() == EXPECTED.keys()
    for name, (table, digest) in EXPECTED.items():
        data = profiles[name].read_bytes()
        profile = json.loads(data)
        assert profile["platform"] == "fortiadc", name
        assert profile["table"] == table, name
        assert sha256(data).hexdigest() == digest, name
