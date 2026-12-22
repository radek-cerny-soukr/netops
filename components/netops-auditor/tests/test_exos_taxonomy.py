"""ExtremeXOS taxonomy checks through the catalog, engine and Auditor CLI."""
import asyncio
import json
from pathlib import Path
from subprocess import CompletedProcess

import pytest
from fastmcp import Client

from netops_auditor import cli, engine, mcp_server, platforms
from netops_auditor.plugin_host import xt_layer
from test_channel_events_on_failure import DEVICE, TENANT, stored, write_inventory, write_vault
from test_multiplatform_collect import Transport, X440_SWITCH, EXOS_VERSION_ANSWER

checks_exos = xt_layer("audit.checks_exos")
l1_exos = xt_layer("audit.l1_exos")

FIXTURES = Path(__file__).parent / "fixtures"
HELPER = FIXTURES.parents[2] / "netops-helper/tests/fixtures/real"
EXAMPLE = FIXTURES / "exos_clean.conf"
INTENTS = {
    "mgmt.lockout": {"account_lockout_required": ["user01"]},
    "mgmt.access-acl": {"management_prefixes": ["192.0.2.0/24"]},
    "aaa.external-login": {"external_aaa_required": True},
    "time.ntp-auth": {"ntp_auth_required": True},
    "logging.syslog-level": {"syslog_severity": "warning"},
    "services.edge-discovery": {"ports": {"2": {"role": "edge", "discovery_allowed": False}}},
    "l2.bpdu-guard": {"ports": {"2": {"role": "edge"}}},
    "l2.default-vlan": {"ports": {"2": {"role": "edge", "default_vlan_allowed": False}}},
    "l2.dhcp-snooping": {"ports": {"1": {"role": "edge"}, "2": {"role": "edge"}},
                        "dhcp_snooping_vlans": [10], "trusted_dhcp_ports": ["1"]},
    "l2.storm-control": {"ports": {"2": {"role": "edge", "storm_control_required": True}}},
    "ports.unused-up": {"ports": {"2": {"role": "unused"}}},
}
IDS = tuple("exos." + key for key in (
    "mgmt.http-enabled", "mgmt.idle-timeout", "mgmt.lockout", "mgmt.access-acl",
    "aaa.external-login", "snmp.v1v2c-community", "snmp.v3-auth-priv", "time.ntp-auth",
    "logging.syslog-level", "services.edge-discovery", "l2.bpdu-guard", "l2.default-vlan",
    "l2.dhcp-snooping", "l2.storm-control", "ports.unused-up",
))
RULES = {rule.id: rule for rule in engine.load_catalog("exos")}
ACL = """
entry permit-management {
    if { source-address 192.0.2.0/24; }
    then { permit; }
}
entry deny-other {
    if {}
    then { deny; }
}
"""


def example(rule_id, case):
    return (FIXTURES / "rules" / rule_id / (case + ".conf")).read_text()


def audit(rule_id, body, *, auxiliary=None, live=True, verified=(), intent=None):
    sections = {key: platforms.SectionVisibility("visible", "verified-profile") for key in verified}
    snapshot = platforms.SnapshotMetadata("exos", sections=sections, auxiliary=auxiliary or {}, complete=True)
    context = platforms.AuditContext(INTENTS.get(rule_id.removeprefix("exos."), {}) if intent is None else intent,
                                     snapshot=snapshot, live=live)
    hits, states = engine.evaluate(l1_exos.parse(body), TENANT, DEVICE, [RULES[rule_id]], context=context)
    return hits, states[rule_id]


@pytest.mark.parametrize("rule_id", IDS)
@pytest.mark.parametrize("case", ("positive", "negative", "not-evaluated"))
def test_taxonomy_fixture(rule_id, case):
    supporting = {"ssh access-profile example-sources": ACL} if rule_id == "exos.mgmt.access-acl" else {}
    hits, status = audit(rule_id, example(rule_id, case), auxiliary=supporting)
    assert status[0] == ("not-evaluated" if case == "not-evaluated" else "evaluated")
    assert bool(status[1]) == (case == "not-evaluated")
    assert len(hits) == (case == "positive")
    assert "SECRET-DATA" not in json.dumps([item.as_dict() for item in hits])


@pytest.mark.parametrize("key", INTENTS)
def test_missing_intent_short_circuits_before_missing_sections(key):
    # A rule the intent does not request reads nothing: not evaluated, never a pass.
    assert audit("exos." + key, "", intent={}) == ((), ("not-evaluated", "policy-not-configured"))


def test_unknown_port_keeps_direct_finding_and_gap():
    rule_id = "exos.ports.unused-up"
    intent = {"ports": {"2": {"role": "unused"}, "5": {"role": "unused"}}}
    hits, status = audit(rule_id, example(rule_id, "positive").replace("disable ports all\n", ""), intent=intent)
    assert status[0] == "not-evaluated"
    assert [hit.object_key for hit in hits] == ["2"]


def test_discovery_default_requires_verified_port_scope():
    rule_id = "exos.services.edge-discovery"
    body = example(rule_id, "not-evaluated") + "# Module edp configuration.\nconfigure vr VR-Default add ports 1-4\n"
    assert audit(rule_id, body)[1][0] == "not-evaluated"
    assert audit(rule_id, body, verified=("edp",))[0][0].object_key == "2"


def test_acl_uses_first_match():
    rule_id = "exos.mgmt.access-acl"
    key = "ssh access-profile example-sources"
    body = example(rule_id, "negative")
    permit_all = "entry permit-all { if {} then { permit; } }\n"
    assert audit(rule_id, body, auxiliary={key: permit_all + ACL})[0][0].object_key == "ssh"
    assert not audit(rule_id, body, auxiliary={key: ACL + permit_all})[0]


def test_snmp_communities_aggregate_and_remain_private():
    rule_id = "exos.snmp.v1v2c-community"
    original = example(rule_id, "positive")
    first, _ = audit(rule_id, original.replace("SECRET-DATA", "CanaryCommunity"))
    second, _ = audit(rule_id, original.replace("SECRET-DATA", "DifferentCommunity"))
    assert len(first) == 1
    assert first[0].fingerprint() == second[0].fingerprint()
    assert "Canary" not in json.dumps(first[0].as_dict())


def test_removed_or_disabled_communities_leave_no_active_entry():
    rule_id = "exos.snmp.v1v2c-community"
    body = example(rule_id, "positive")
    body += "configure snmp delete community readonly SECRET-DATA\ndisable snmpv3 community sample-index\n"
    assert audit(rule_id, body, verified=("snmpMaster",)) == ((), ("evaluated", ""))
    assert audit(rule_id, body + "enable snmpv3 community sample-index\n")[0]


def test_no_sntp_regression_in_both_captured_ntp_views():
    rule_id = "exos.time.no-sntp-client"
    for filename in ("vm-ntp.out", "x440-ntp.out"):
        data = (HELPER / "exos/switch-health" / filename).read_text()
        assert "NTP                 : Disabled" in data
        assert "Authentication      : Disabled" in data
        assert engine.run(l1_exos.parse("# Module netTools configuration.\n"
                                        "configure sntp-client primary 192.0.2.1\n"),
                          TENANT, DEVICE, [RULES[rule_id]]) == ()


def test_enabled_sntp_proves_missing_ntp_authentication():
    rule_id = "exos.time.ntp-auth"
    body = "# Module netTools configuration.\nconfigure sntp-client primary 192.0.2.1\nenable sntp-client\n"
    hits, status = audit(rule_id, body)
    assert status == ("evaluated", "")
    assert hits[0].evidence == (("state", "sntp-only"),)
    assert audit(rule_id, body + "enable ntp vr VR-Default\n")[1][0] == "not-evaluated"


def test_ntp_server_uses_its_own_vr():
    rule_id = "exos.time.ntp-auth"
    body = example(rule_id, "negative")
    changed = body.replace("enable ntp\n", "enable ntp vr AuditVR\n").replace("key 5\n", "key 5 vr AuditVR\n")
    assert audit(rule_id, changed) == ((), ("evaluated", ""))
    assert audit(rule_id, changed.replace("vr AuditVR\n", "vr OtherVR\n", 1))[1][0] == "not-evaluated"


def test_lockout_readback_of_account_flags():
    rule_id = "exos.mgmt.lockout"
    body = example(rule_id, "not-evaluated")
    readback = ("  user01    None      None None   0 None       U       - ------\n"
                "Lockout Time Config: (U) Account remains locked until cleared.\n"
                "Flags: (l) Account lockout on login failures enabled\n")
    hits, status = audit(rule_id, body, auxiliary={"accounts password-policy": readback})
    assert status == ("evaluated", "")
    assert hits[0].object_key == "user01"
    assert audit(rule_id, body, auxiliary={
        "accounts password-policy": readback.replace("------", "--l---"),
    }) == ((), ("evaluated", ""))


def _inventory(tmp_path):
    path = write_inventory(tmp_path)
    payload = json.loads(path.read_text())
    payload["devices"][0]["platform"] = "exos"
    payload["devices"][0]["auditor"]["required_sections"] = ["vlan", "telnetd"]
    path.write_text(json.dumps(payload))
    return path


def _collect(tmp_path, database, *options):
    return cli.main(["collect", "--inventory", str(_inventory(tmp_path)), "--vault", str(write_vault(tmp_path)),
                     "--device", DEVICE, "--tenant", TENANT, "--store", str(database), "--json", *options])


def test_cli_to_parser_store_and_mcp(tmp_path, monkeypatch, capsys):
    # A collected dump is complete only up to its terminal module header (vpex on the measured
    # X440 and EXOS-VM layouts); the same text goes through the file channel.
    body = EXAMPLE.read_text() + example("exos.mgmt.http-enabled", "positive") + "#\n# Module vpex configuration.\n#\n"
    config = tmp_path / "switch.conf"
    config.write_text(body)
    database = tmp_path / "state.sqlite"
    # Terminal control output (here CR line ends) leaves a collected dump without its proof of end.
    transport = Transport("show configuration", body.replace("\n", "\r\n").encode())
    transport.install(monkeypatch)
    assert _collect(tmp_path, tmp_path / "crlf.sqlite") == cli.EXIT_INCOMPLETE
    crlf = json.loads(capsys.readouterr().out)
    assert [item["rule_id"] for item in crlf["findings"]] == ["exos.snapshot.incomplete"]
    assert crlf["findings"][0]["evidence"]["reason"] == "truncated"

    # The one-shot exec answer as the switch sends it.
    transport.answers["show configuration"] = body.encode()
    transport.answers.update({"show version": EXOS_VERSION_ANSWER, "show switch": X440_SWITCH})
    transport.commands.clear()
    assert _collect(tmp_path, database) == cli.EXIT_INCOMPLETE
    collected = json.loads(capsys.readouterr().out)
    assert transport.commands == ["show configuration", "show version", "show switch"]
    assert cli.main(["run", "--config", str(config), "--platform", "exos", "--tenant", TENANT,
                     "--device", DEVICE, "--json"]) == cli.EXIT_OK
    offline = json.loads(capsys.readouterr().out)
    assert offline["findings"] == collected["findings"]
    assert len(collected["findings"]) == 1

    monkeypatch.setattr(mcp_server, "_CONFIGURATION", None)
    mcp_server.configure({mcp_server.STORE_VARIABLE: str(database), mcp_server.TENANT_VARIABLE: TENANT,
                          mcp_server.CATALOG_VARIABLE: "exos"})

    async def request():
        async with Client(mcp_server.mcp) as client:
            status = await client.call_tool("audit_status", {"device": DEVICE, "platform": "exos"})
            summary = await client.call_tool("findings_summary", {
                "device": DEVICE, "platform": "exos", "rule_id": "exos.mgmt.http-enabled"})
            return json.loads(status.content[0].text), json.loads(summary.content[0].text)

    status, summary = asyncio.run(request())
    assert status["devices"][0]["coverage"]["counts"]["evaluated"] > 0
    assert summary["returned"] == 1
    assert "SECRET-DATA" not in json.dumps(summary)


def test_archived_vm_configuration_reaches_the_catalog():
    path = HELPER / "exos/switch-config-20261118/vm-running.out"
    tree = l1_exos.parse(path.read_text())
    assert {"vlan", "edp", "ntp", "thttpd", "snmpMaster"} <= set(tree.modules)
    assert not tree.unterminated_upm
    hits, states = engine.evaluate(tree, TENANT, DEVICE, tuple(RULES.values()),
                                   context=platforms.AuditContext(live=True))
    assert all(hit.rule_id in RULES for hit in hits)
    # Without collection metadata the measured HTTP default applies: a later module header follows thttpd.
    assert states["exos.mgmt.http-enabled"] == ("evaluated", "")
    assert [hit.object_key for hit in hits if hit.rule_id == "exos.mgmt.http-enabled"] == ["http"]


def test_ro_refusal_with_nonzero_exec_leaves_no_run(tmp_path, monkeypatch, capsys):
    body = (HELPER / "platform_baseline_20261117/x440-show_configuration.out").read_bytes()
    transport = Transport("show configuration", body)
    monkeypatch.setattr(transport, "run", lambda command, **kwargs: CompletedProcess(command, 254, body, b""))
    transport.install(monkeypatch)
    database = tmp_path / "state.sqlite"
    assert _collect(tmp_path, database) == cli.EXIT_ERROR
    assert "exit status 254" in capsys.readouterr().err
    runs, events = stored(database)
    assert not runs and events[0][1:] == ("failed", None)


def test_legacy_clean_and_native_vlan_identity():
    assert engine.run(l1_exos.parse(EXAMPLE.read_text()), TENANT, DEVICE, tuple(RULES.values())) == ()
    rule_id = "exos.management.port-native"
    policy = json.loads((FIXTURES / "rules" / rule_id / "positive.policy.json").read_text())
    hits = engine.run(l1_exos.parse(example(rule_id, "positive")), TENANT, DEVICE, [RULES[rule_id]], policy)
    assert hits and all(item.rule_id == rule_id and item.rule_version == 1 for item in hits)


# A complete EXOS dump read over SSH, with its software version, proves its modules; the rules
# then apply the defaults measured on 33.6.1.14 and 33.7.1.6 for settings the dump omits.
GOLDEN = FIXTURES.parents[2] / "netops-admin/tests/golden/exos/33.7.1.6-patch1-11/X440G2-12p-10G4"
# The capture of an interactive session starts with its paging notice; an exec read has none.
DUMP = (GOLDEN / "show-configuration/X440-G2-12p-10G4__normal-redacted-secrets.conf").read_bytes().split(b"\n", 1)[1]
VERSION = (GOLDEN / "show-version/X440-G2-12p-10G4__normal.conf").read_bytes()
# Derived: port 10 disabled in the printed form of the device (netops-admin
# tests/fixtures/exos_port_poe/x440__36-cfgvlan-dis.out, same release).
PORT_10_DISABLED = DUMP.replace(b"configure vr VR-Default add ports 1-16\n",
                                b"configure vr VR-Default add ports 1-16\ndisable port 10\n", 1)
DEFAULT_RULES = ("exos.mgmt.http-enabled", "exos.mgmt.idle-timeout", "exos.snmp.v1v2c-community",
                 "exos.snmp.v3-auth-priv")
EDGE = {"role": "edge", "discovery_allowed": False, "default_vlan_allowed": False, "storm_control_required": True}
INTENT = {"audit_intent": {
    "account_lockout_required": ["admin"], "management_prefixes": ["192.0.2.0/24"], "external_aaa_required": True,
    "ports": {"2": EDGE, "3": {"role": "unused"}, "10": {"role": "unused"}},
}}


def _proven_collect(tmp_path, monkeypatch, capsys, data=DUMP, version=VERSION, *options):
    transport = Transport("show configuration", data, {"show version": version, "show switch": X440_SWITCH})
    transport.install(monkeypatch)
    code = _collect(tmp_path, tmp_path / "state.sqlite", *options)
    assert transport.commands == ["show configuration", "show version"] + (["show switch"] if version else [])
    report = json.loads(capsys.readouterr().out)
    return code, report, {(item["rule_id"], item["object_key"]): item["evidence"] for item in report["findings"]}


def test_proven_dump_applies_measured_defaults(tmp_path, monkeypatch, capsys):
    code, report, found = _proven_collect(tmp_path, monkeypatch, capsys)
    assert {rule: report["rule_status"][rule]["status"] for rule in DEFAULT_RULES} == dict.fromkeys(
        DEFAULT_RULES, "evaluated")
    # HTTP is on by default; the idle timer is on and SNMP access is off by default.
    assert found[("exos.mgmt.http-enabled", "http")] == {"state": "enabled"}
    assert not [key for key in found if key[0] in DEFAULT_RULES[1:]]
    assert report["coverage"]["actionable_gaps"] == [] and report["evaluation_complete"]
    assert code == cli.EXIT_OK


def test_dump_without_a_known_version_keeps_the_defaults_unproven(tmp_path, monkeypatch, capsys):
    code, report, found = _proven_collect(tmp_path, monkeypatch, capsys, DUMP, b"")
    assert code == cli.EXIT_INCOMPLETE
    assert {rule: report["rule_status"][rule]["status"] for rule in DEFAULT_RULES} == dict.fromkeys(
        DEFAULT_RULES, "not-evaluated")
    assert not [key for key in found if key[0] in DEFAULT_RULES]


def test_proven_dump_applies_defaults_to_declared_intent(tmp_path, monkeypatch, capsys):
    policy = tmp_path / "intent.json"
    policy.write_text(json.dumps(INTENT))
    code, report, found = _proven_collect(tmp_path, monkeypatch, capsys, PORT_10_DISABLED, VERSION,
                                          "--policy", str(policy))
    expected = {
        ("exos.mgmt.lockout", "admin"): "disabled",
        ("exos.mgmt.access-acl", "ssh"): "no-filter",
        ("exos.aaa.external-login", "external-login"): "disabled",
        ("exos.services.edge-discovery", "2"): "edp-transmitting",
        ("exos.l2.default-vlan", "2"): "untagged-vlan-1",
        ("exos.l2.storm-control", "2"): "broadcast-unlimited",
        ("exos.ports.unused-up", "3"): "administratively-enabled",
    }
    assert {key: found[key]["state"] for key in expected if key in found} == expected
    # Port 10 is disabled with the singular form the device prints.
    assert ("exos.ports.unused-up", "10") not in found
    assert report["rule_status"]["exos.ports.unused-up"]["status"] == "evaluated"
    # STP domain membership through the default s0 auto-bind is not inferred.
    assert [gap["rule_id"] for gap in report["coverage"]["actionable_gaps"]] == ["exos.l2.bpdu-guard"]
    assert code == cli.EXIT_INCOMPLETE


# The default HTTP listener measured read-only on 2026-11-25; real captures stay with the Admin fixtures.
THTTPD = FIXTURES.parents[2] / "netops-admin/tests/fixtures/exos_default_http"
MEASURED = ("exosvm-33.6.1.14", "x440g2-12p-10g4-33.7.1.6", "x435-8p-4s-33.7.1.6")
HTTP = "exos.mgmt.http-enabled"
NEXT_MODULE = "#\n# Module twamp configuration.\n#\n"


def _measured(device, name):
    return (THTTPD / ("%s__%s.txt" % (device, name))).read_text()


def _without_metadata(body, context=None):
    hits, states = engine.evaluate(l1_exos.parse(body), TENANT, DEVICE, [RULES[HTTP]], context=context)
    return [(hit.object_key, dict(hit.evidence)) for hit in hits], states[HTTP]


@pytest.mark.parametrize("device", MEASURED)
def test_measured_default_http_listener(device):
    normal = _measured(device, "show-configuration-thttpd")
    assert "enable web https\n" in normal and "web http\n" not in normal
    assert "enable web http\n" in _measured(device, "show-configuration-thttpd-detail")
    assert "Web access                       : Enabled (tcp port 80)" in _measured(device, "show-management-web")
    assert " Ready " in _measured(device, "show-process-thttpd")
    headers = _measured(device, "module-headers").splitlines()
    assert len(headers) == 3 and headers[1] == "# Module thttpd configuration."
    # The default the rule applies is the measured one.
    assert checks_exos._DEFAULTS["web http"] == ("thttpd", "enabled")
    # A file or the Admin audit gate: the whole module is printed, so HTTP runs by default.
    assert _without_metadata(normal + NEXT_MODULE) == ([("http", {"state": "enabled"})], ("evaluated", ""))


def test_default_http_listener_in_a_whole_anonymised_dump():
    text = DUMP.decode()
    assert _without_metadata(text) == ([("http", {"state": "enabled"})], ("evaluated", ""))
    # Derived: HTTP turned off is printed in the module and clears the finding.
    off = text.replace("enable web https\n", "disable web http\nenable web https\n", 1)
    assert _without_metadata(off) == ([], ("evaluated", ""))
    # The same text through the file run of the CLI context.
    assert _without_metadata(text, platforms.AuditContext())[0] == [("http", {"state": "enabled"})]


def test_a_dump_that_ends_inside_thttpd_keeps_http_unproven():
    cut = DUMP.decode()[:DUMP.decode().index(NEXT_MODULE)]
    assert _without_metadata(cut) == ([], ("not-evaluated", "http-listener-unproven"))
    assert _without_metadata(example(HTTP, "not-evaluated")) == ([], ("not-evaluated", "http-listener-unproven"))


def test_collection_metadata_decides_the_http_default_by_its_own_proof():
    normal = _measured("exosvm-33.6.1.14", "show-configuration-thttpd") + NEXT_MODULE
    unproven = platforms.SnapshotMetadata("exos", integrity_reason="unknown-end-format")
    assert _without_metadata(normal, platforms.AuditContext(snapshot=unproven, live=True)) == (
        [], ("not-evaluated", "http-listener-unproven"))


# Only the measured form of the dump proves the whole thttpd module.
ARCHIVED = (
    GOLDEN / "show-configuration/X440-G2-12p-10G4__normal-redacted-secrets.conf",
    GOLDEN.parent / "X435-8P-4S/show-configuration/X435-8P-4S__normal-redacted-secrets.conf",
    HELPER / "exos/switch-config-20261118/vm-running.out",
    HELPER / "exos/switch-config-20261118/x440-running.out",
)
THTTPD_HEADER = "#\n# Module thttpd configuration.\n"


def _headers(text):
    return [line[len("# Module "):-len(" configuration.")] for line in text.splitlines() if line.startswith("# Module ")]


def _http_dump():
    return DUMP.decode()


def _cut():
    text = _http_dump()
    return text[:text.index(NEXT_MODULE)]


@pytest.mark.parametrize("path", ARCHIVED, ids=lambda path: path.name)
def test_the_module_order_is_the_one_of_the_archived_dumps(path):
    headers = _headers(path.read_text())
    ranks = [checks_exos._MODULE_RANK[name] for name in headers]
    assert ranks == sorted(set(ranks))
    assert headers[headers.index("thttpd") + 1] == "twamp"


@pytest.mark.parametrize("device", MEASURED)
def test_the_module_order_is_the_one_of_the_measured_switches(device):
    headers = _headers(_measured(device, "module-headers"))
    ranks = [checks_exos._MODULE_RANK[name] for name in headers]
    assert ranks == sorted(set(ranks)) and headers[1:] == ["thttpd", "twamp"]
    whole = _headers(_measured(device, "module-order"))
    ranks = [checks_exos._MODULE_RANK[name] for name in whole]
    assert ranks == sorted(set(ranks)) and whole[0] == "devmgr"
    assert whole[whole.index("thttpd") - 1:whole.index("thttpd") + 2] == headers
    assert whole[whole.index("vlan") + 1] == "mcmgr"


def test_every_module_of_the_order_is_printed_by_a_measured_or_archived_dump():
    printed = {name for path in ARCHIVED for name in _headers(path.read_text())}
    printed |= {name for device in MEASURED for name in _headers(_measured(device, "module-order"))}
    assert printed == set(checks_exos._MODULE_ORDER)


def test_the_documented_boundary_proves_the_module():
    # The dump may end right after the header that the measured switches print after thttpd.
    assert _without_metadata(_cut() + NEXT_MODULE) == ([("http", {"state": "enabled"})], ("evaluated", ""))
    assert _without_metadata(_cut() + NEXT_MODULE.rstrip("#\n") + "\n") == (
        [("http", {"state": "enabled"})], ("evaluated", ""))


def _forged():
    text, cut = _http_dump(), _cut()
    return {
        "unknown-module": cut + "#\n# Module bogus configuration.\n#\n",
        "unknown-module-earlier": "#\n# Module bogus configuration.\n#\n" + text,
        "successor-skipped": cut + "#\n# Module upm configuration.\n#\n",
        "earlier-module-after-thttpd": cut + "#\n# Module aaa configuration.\n#\n",
        "successor-before-thttpd": text.replace(NEXT_MODULE, "#\n# twamp moved\n", 1).replace(
            THTTPD_HEADER, NEXT_MODULE + "#\n" + THTTPD_HEADER, 1),
        "repeated-thttpd": cut + THTTPD_HEADER + "#\n" + text[text.index(NEXT_MODULE):],
        "repeated-successor": text.replace(NEXT_MODULE, NEXT_MODULE + "#\n" + NEXT_MODULE, 1),
        "repeated-earlier-module": text.replace(THTTPD_HEADER, "#\n# Module vlan configuration.\n#\n" + THTTPD_HEADER, 1),
        "spacing": cut + "#\n#  Module twamp configuration.\n#\n",
        "lower-case": cut + "#\n# module twamp configuration.\n#\n",
        "trailing-space": cut + "#\n# Module twamp configuration. \n#\n",
        "indented": cut + "#\n # Module twamp configuration.\n#\n",
        "carriage-return": cut + "#\r\n# Module twamp configuration.\r\n#\r\n",
        "unterminated-header": cut + "#\n# Module twamp configuration.",
        "unterminated-dump": text.rstrip("\n"),
        "control-character": text.replace("enable web https\n", "enable web https\x1b[K\n", 1),
    }


@pytest.mark.parametrize("variant", sorted(_forged()))
def test_a_forged_reordered_or_repeated_boundary_keeps_http_unproven(variant):
    body = _forged()[variant]
    assert "web http\n" not in body.replace("web https", "")
    expected = ([], ("not-evaluated", "http-listener-unproven"))
    assert _without_metadata(body) == expected
    assert _without_metadata(body, platforms.AuditContext()) == expected


def test_the_dump_cut_inside_thttpd_keeps_http_unproven_with_or_without_later_text():
    assert _without_metadata(_cut()) == ([], ("not-evaluated", "http-listener-unproven"))
    # Commands after thttpd without a header still belong to the module that was cut.
    assert _without_metadata(_cut() + "configure snmp sysName x\n") == ([], ("not-evaluated", "http-listener-unproven"))


def test_a_header_inside_an_upm_profile_does_not_close_thttpd():
    body = _cut() + "create upm profile p\n#\n# Module twamp configuration.\n#\n.\n"
    assert _without_metadata(body) == ([], ("not-evaluated", "http-listener-unproven"))


# The Auditor reports the rule as not evaluated when the thttpd module and HTTP command are both absent.
def _without_thttpd():
    text = _http_dump()
    module = _measured("x440g2-12p-10g4-33.7.1.6", "show-configuration-thttpd")
    assert module in text
    return text.replace(module, "", 1)


@pytest.mark.parametrize("context", (None, platforms.AuditContext()), ids=("admin", "file"))
def test_a_dump_without_the_thttpd_module_keeps_http_unproven(context):
    expected = ([], ("not-evaluated", "http-listener-unproven"))
    assert _without_metadata(_without_thttpd(), context) == expected
    assert _without_metadata(EXAMPLE.read_text(), context) == expected
    assert _without_metadata("", context) == expected
    # The whole catalog: the rule is the one that the dump leaves open.
    hits, states = engine.evaluate(l1_exos.parse(_without_thttpd()), TENANT, DEVICE, tuple(RULES.values()),
                                   context=context)
    assert states[HTTP] == ("not-evaluated", "http-listener-unproven")
    assert HTTP not in {hit.rule_id for hit in hits}


def test_the_file_run_reports_the_missing_thttpd_module_as_a_gap(tmp_path, capsys):
    config = tmp_path / "switch.conf"
    config.write_text(_without_thttpd())
    assert cli.main(["run", "--config", str(config), "--platform", "exos", "--tenant", TENANT,
                     "--device", DEVICE, "--json"]) == cli.EXIT_INCOMPLETE
    report = json.loads(capsys.readouterr().out)
    assert {key: report["rule_status"][HTTP][key] for key in ("status", "reason")} == {
        "status": "not-evaluated", "reason": "http-listener-unproven"}
    assert HTTP in [gap["rule_id"] for gap in report["coverage"]["actionable_gaps"]]
    assert not report["evaluation_complete"]
