"""Public texts of the IOS, EOS and NX-OS save previews (redaction version 2, docs/security/secret-classes.md).

The save diff is published as the device printed it: banners, macros, crypto stanzas, ACLs, routes, servers
and descriptions stay; only the values of the secret classes are masked by the shared Cisco dialect rules
(netops_core.disclosure.secret_syntax_indented), together with the login secrets of the session.  The public form is
named ``redacted-v2`` in the plan state and bound by plan_sha256; a plan previewed with the earlier form is
refused with the advice to preview again (docs/security/redaction-versions.md).  The diffs below are SYNTHETIC
in the measured formats of the existing save tests; the IOS configuration is the measured fixture of
test_ios_ios_system_services.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from netops_admin import engine, plugin_host
from netops_admin.errors import Rejected

exec_nxos = plugin_host.cisco_layer("adapter.exec_nxos")
ios_save = plugin_host.cisco_layer("adapter.ios_save")

eos_save = plugin_host.family_layer("eos", "adapter.eos_save")

R = "<REDACTED>"
IOS = (Path(__file__).parent / "fixtures" / "ios_ios_system_services" / "iosv-base.txt").read_text()

EOS_DIFF = "\n".join((
    "--- flash:/startup-config", "+++ system:/running-config", "@@ -1,3 +1,8 @@",
    " hostname eos1",
    "+ip route 0.0.0.0/0 192.0.2.1",
    "+ip access-list ACL-MGMT",
    "+   10 permit tcp 192.0.2.0/24 any eq ssh",
    "+snmp-server community pub ro",
    "+username op role network-admin secret sha512 $6$salt$hash",
    " interface Ethernet1",
    "    description uplink to spine1",
)) + "\n"

NXOS_DIFF = "\n".join((
    "*** Startup-config", "--- Running-config", "***************", "*** 10,12 ****", "--- 10,16 ----",
    "  hostname n1",
    "+ ip access-list ACL-MGMT",
    "+ snmp-server host 192.0.2.61 traps version 2c pub",
    "+   ip ospf authentication message-digest",
    "+   ip ospf message-digest-key 1 md5 3 Kx0ospf",
    "  interface Ethernet1/1",
    "    description uplink Kn0wn",
)) + "\n"


def test_eos_save_diff_keeps_network_facts_and_masks_only_secret_values():
    state = eos_save.parse_diff(EOS_DIFF)
    assert state["snapshot_input"] == eos_save.SNAPSHOT_INPUT == "redacted-v2"
    assert state["diff"] == [
        "--- flash:/startup-config", "+++ system:/running-config", "@@ -1,3 +1,8 @@", " hostname eos1",
        "+ip route 0.0.0.0/0 192.0.2.1", "+ip access-list ACL-MGMT", "+   10 permit tcp 192.0.2.0/24 any eq ssh",
        "+snmp-server community " + R + " ro", "+username op role network-admin secret sha512 " + R,
        " interface Ethernet1", "    description uplink to spine1"]
    assert eos_save.parse_diff("") == {"diff_sha256": eos_save._sha(""), "diff": [], "snapshot_input": "redacted-v2"}


def test_nxos_save_diff_keeps_network_facts_and_masks_secret_values_and_session_secrets():
    state = exec_nxos.parse_save_diff(NXOS_DIFF, secrets=("Kn0wn",))
    assert state["snapshot_input"] == "redacted-v2"
    assert state["diff"][5:] == [
        "  hostname n1", "+ ip access-list ACL-MGMT", "+ snmp-server host 192.0.2.61 traps version 2c " + R,
        "+   ip ospf authentication message-digest", "+   ip ospf message-digest-key 1 md5 3 " + R,
        "  interface Ethernet1/1", "    description uplink " + R]
    assert not any(value in "\n".join(state["diff"]) for value in ("Kx0ospf", "Kn0wn", " pub"))


def test_ios_save_text_returns_banner_macro_and_crypto_stanzas_with_values_masked():
    extra = ("banner motd ^C\nAuthorized access only\n^C\nmacro name ACCESS\n switchport mode access\n@\n"
             "crypto pki trustpoint TP-self-signed-1\n rsakeypair TP-self-signed-1\n"
             "snmp-server community Kc0mm RO\nntp server 192.0.2.123 key 1\nntp authentication-key 1 md5 Kntp 7\n")
    head, unused = IOS.rsplit("\nend", 1)
    private, public = ios_save._lines(head + "\n" + extra + "end\n", "15.9(3)M12", secrets=("Kn0wn",))
    joined = "\n".join(public)
    for line in ("banner motd ^C", "Authorized access only", "macro name ACCESS", " switchport mode access",
                 "crypto pki trustpoint TP-self-signed-1", " rsakeypair TP-self-signed-1",
                 "snmp-server community " + R + " RO", "ntp server 192.0.2.123 key 1",
                 "ntp authentication-key 1 md5 " + R + " 7"):
        assert line in public, line
    assert "Kc0mm" not in joined and "Kntp" not in joined
    assert len(private) == len(public)


@pytest.mark.parametrize("old_form", [None, "redacted-v1"])
def test_unapproved_save_plan_of_the_earlier_public_form_is_refused_with_replan_advice(old_form):
    ios_before = {"startup_sha256": "0" * 64, "running_sha256": "1" * 64, "diff": ["--- startup-config"]}
    eos_before = {"diff_sha256": "0" * 64, "diff": ["--- flash:/startup-config"]}
    for before, module in ((ios_before, ios_save), (eos_before, eos_save)):
        if old_form is not None:
            before = {**before, "snapshot_input": old_form}
        plan = {"platform": "ios" if module is ios_save else "nxos", "predicted": {"before": before, "after": {}}}
        with pytest.raises(Rejected) as refused:
            module.valid_plan(plan)
        assert refused.value.reason_codes == ["redaction_version_changed"]
        assert "run a new preview" in refused.value.reasons[0]


def test_plan_sha256_binds_the_public_form():
    before = eos_save.parse_diff(EOS_DIFF)
    plan = {"device": "eos1", "platform": "eos", "firmware": "4.36.1F", "commands": [eos_save.COMMAND], "inverse": [],
            "table": eos_save.TABLE, "key": eos_save.TABLE, "op": "save", "rest_sha256": "2" * 64,
            "snapshot_sha256": "2" * 64, "request_sha256": "3" * 64, "safeguard_id": None,
            "predicted": {"before": before, "after": eos_save.parse_diff("")}}
    digest = engine.plan_digest(plan)
    earlier = {**plan, "predicted": {"before": {**before, "snapshot_input": "redacted-v1"},
                                     "after": eos_save.parse_diff("")}}
    assert engine.plan_digest(earlier) != digest
