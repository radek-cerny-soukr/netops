"""Visibility, scope proof and redaction of a live FortiADC read (U1-5, U1-6, U1-7, U1-8)."""
from netops_helper import configuration as config_host
import dataclasses
import hashlib
import json
import re
import sqlite3
from contextlib import closing

import pytest
from netops_core.session import fortinet_session

import fortiadc_fake as fake
from support.fortinet import checks_fortiadc, fortiadc_audit
from netops_auditor import cli, collect, engine, mcp_server, sarif
from netops_core.plugins.ft.identity import fortios as l1_fortios
from netops_auditor.engine import evaluate, load_catalog

STATUS = fake.status_body()
IDENTITY = checks_fortiadc.TESTED
RULES = load_catalog("fortiadc")
TAIL = "config security web-vulnerability-scanner integration\nend\n"
# Inserted blocks go before a middle block so the export keeps its first and last blocks.
ANCHOR = "config load-balance pool\n"


def live_states(text, login=fake.LOGIN):
    audited = fortiadc_audit.audited(IDENTITY, text.encode(), login)
    assert audited.integrity_reason == ""
    policy = checks_fortiadc.attach({}, audited.context)
    findings, states = evaluate(audited.tree, "t", "adc", RULES, policy)
    return audited, findings, states


def offline_states(text, limitations):
    digest = hashlib.sha256(text.encode()).hexdigest()
    context = checks_fortiadc.build_context({
        "version": 1, "sha256": digest, "identity": dict(zip(("platform", "version", "build"), IDENTITY)),
        "configuration_complete": not limitations, "visibility_limitations": sorted(limitations)}, digest)
    findings, states = evaluate(l1_fortios.parse(text), "t", "adc", RULES, checks_fortiadc.attach({}, context))
    return findings, states


def with_http(text):
    return text.replace("set allowaccess https ping ssh snmp", "set allowaccess http https ping ssh snmp")


def test_read_profile_with_an_http_finding_is_not_evaluated_live_but_offline_as_before():
    # user01 is the export's own account without networking (as netops-read in the lab).
    text = with_http(fake.export_text())
    audited, findings, states = live_states(text, login="user01")
    assert sorted(audited.context.limitations) == ["admin-rows-unverified", "networking", "share-resource", "user"]
    assert states["fortiadc.mgmt.plaintext-admin-access"] == ("not-evaluated", "visibility:networking")
    assert not any(item.rule_id == "fortiadc.mgmt.plaintext-admin-access" for item in findings)
    findings, states = offline_states(text, ["networking", "share-resource", "user"])
    assert states["fortiadc.mgmt.plaintext-admin-access"] == ("evaluated", "")
    assert any(item.rule_id == "fortiadc.mgmt.plaintext-admin-access" for item in findings)


def test_full_read_profile_still_limits_the_filtered_admin_table():
    _audited, _findings, states = live_states(fake.with_account(fake.export_text()))
    assert states["fortiadc.mgmt.trusted-hosts-open"] == ("not-evaluated", "visibility:admin-rows-unverified")
    assert states["fortiadc.mgmt.plaintext-admin-access"] == ("evaluated", "")


def test_system_administrator_from_the_same_export_has_full_scope():
    audited, findings, states = live_states(fake.with_account(fake.export_text(), system_admin=True))
    assert audited.context.complete and not audited.context.limitations
    assert states["fortiadc.mgmt.trusted-hosts-open"] == ("evaluated", "")
    assert any(item.rule_id == "fortiadc.mgmt.trusted-hosts-open" for item in findings)


@pytest.mark.parametrize(("change", "limitation"), [
    (("    set access-profile netops-audit\n", "    set access-profile netops-audit\n    set accprofile-override enable\n"),
     "access-profile-unverified"),
    (("    set access-profile netops-audit\n", "    set access-profile netops-audit\n    set vdom-override enable\n"),
     "vdom-override-unverified"),
    (("edit netops-audit\n    set is-system-admin no", "edit someone-else\n    set is-system-admin no"),
     "access-profile-unverified"),
    (("    set user read\n", "    set user read\n    set extra read\n"), "access-profile-unverified"),
])
def test_assess_limits_unproven_profiles(change, limitation):
    text = fake.with_account(fake.export_text()).replace(*change, 1)
    audited = fortiadc_audit.audited(IDENTITY, text.encode(), fake.LOGIN)
    assert limitation in audited.context.limitations


def test_two_vdoms_reach_the_gate():
    text = fake.with_account(fake.export_text()).replace("config system vdom\nedit root\n",
                                                         "config system vdom\nedit second\nnext\nedit root\n", 1)
    _audited, findings, _states = live_states(text)
    assert [item.rule_id for item in findings] == ["fortiadc.scope.vdom-unsupported"]


def test_absent_family_is_section_absent_and_empty_family_is_evaluated():
    text = fake.with_account(fake.export_text(), system_admin=True)
    audited = fortiadc_audit.audited(IDENTITY, text.encode(), fake.LOGIN)
    start, end = fake.top_block(text, "load-balance pool")
    empty = text[:start] + "config load-balance pool\nend\n" + text[end:]
    _a, _f, states = live_states(empty)
    assert states["fortiadc.lb.pool-no-health-check"] == ("evaluated", "")
    tree = l1_fortios.parse(fake.without_block(text, "load-balance pool"))
    _f, states = evaluate(tree, "t", "adc", RULES, checks_fortiadc.attach({}, audited.context))
    assert states["fortiadc.lb.pool-no-health-check"] == ("not-evaluated", "section-absent")


CANARIES = {
    "name": "CanaryName0001",                # syntactically allowed configured names
    "enc": "CanaryEncValue0002",
    "passwd": "CanaryPasswd0003",
    "community": "CanaryCommunity0004",
    "key": "CanaryPrivateKey0005",
    "short": "Cz9",
    "split-a": "CanarySplit", "split-b": "Value0006",
}


def with_binding(text, command):
    start = text.index("edit LB_CLIENT_SSL_PROF_MODERN\n")
    end = text.index("\nnext\n", start)
    row, count = re.subn(r"(?m)^    set local-certificate-group .*$", "    " + command, text[start:end])
    assert count == 1
    return text[:start] + row + text[end:]


def canary_export():
    text = fake.with_account(fake.export_text(), system_admin=True)
    text = text.replace("edit user01\n", "edit %s\n" % CANARIES["name"])
    text = text.replace("set trusted-hosts 192.0.2.27/32 ::1/128", "set trusted-hosts 0.0.0.0/0")
    text = text.replace("edit POOL_APP\n", "edit %sPool\n" % CANARIES["name"])
    text = text.replace("edit port1\n", "edit %sIf\n" % CANARIES["name"])
    text = with_http(text)
    text = with_binding(text, "set local-certificate-group %sGroup" % CANARIES["name"])
    text = text.replace("edit LB_CLIENT_SSL_PROF_MODERN\n", "edit %sTls\n" % CANARIES["name"])
    extra = ('config system snmp community\nedit 1\n    set name %s\nnext\nend\n'
             'config system dns\n    set password ENC %s\n    set passwd %s\n    set private-key "%s\n%s"\n'
             '    set comments "%s %s"\nend\n') % (
        CANARIES["community"], CANARIES["enc"], CANARIES["passwd"], CANARIES["key"], CANARIES["short"],
        CANARIES["split-a"], CANARIES["split-b"])
    return text.replace(ANCHOR, extra + ANCHOR)


def assert_clean(*texts):
    blob = "\n".join(texts)
    for value in CANARIES.values():
        assert value not in blob
    assert CANARIES["split-a"] + CANARIES["split-b"] not in blob


def outputs(tmp_path, capsys, monkeypatch, export, *, json_flag=True, status=STATUS):
    fake.install(tmp_path, monkeypatch, {"get system status": status, "show full-configuration": export})
    inv, vault = fake.write_inputs(tmp_path)
    database = tmp_path / "audit.sqlite"
    args = ["collect", "--inventory", str(inv), "--vault", str(vault), "--device", "adc-a", "--tenant", "t1",
            "--store", str(database)]
    code = cli.main(args + (["--json"] if json_flag else []))
    out, err = capsys.readouterr()
    store = ""
    if database.exists():
        with closing(sqlite3.connect(database)) as connection:
            store = "\n".join(connection.iterdump())
    return code, out, err, store, database


@pytest.mark.parametrize("variant", ["valid", "truncated", "multiline-open"])
def test_canaries_never_leave_the_process(tmp_path, capsys, monkeypatch, variant):
    export = canary_export()
    if variant == "truncated":
        export = export[:export.index("config system dns\n    set password") + 40]
    elif variant == "multiline-open":
        export = export.replace(TAIL, TAIL + 'config system dns\n    set comments "%s\n' % CANARIES["key"])
    code, out, err, store, database = outputs(tmp_path, capsys, monkeypatch, export)
    report = json.loads(out)
    assert code == cli.EXIT_INCOMPLETE if variant != "valid" else code in (cli.EXIT_OK, cli.EXIT_INCOMPLETE)
    # Text rendering of the same collection.
    sub = tmp_path / "text"
    sub.mkdir()
    _c, text_out, text_err, _s, _d = outputs(sub, capsys, monkeypatch, export, json_flag=False)
    # SARIF: the renderer of run --sarif over the collect report, with the synthetic marker rule described.
    marker = dataclasses.replace(RULES[0], id="fortiadc.snapshot.incomplete", title="snapshot incomplete")
    document = sarif.render(sarif.document(report, [*RULES, marker], "adc-a"))
    # MCP over the same store.
    monkeypatch.setenv("NETOPS_AUDITOR_STORE", str(database))
    monkeypatch.setenv("NETOPS_AUDITOR_TENANT", "t1")
    monkeypatch.setenv("NETOPS_AUDITOR_CATALOG", "fortiadc")
    mcp_server.configure()
    mcp = json.dumps([mcp_server.audit_status(device="adc-a"), mcp_server.findings_summary(platform="fortiadc")])
    assert_clean(out, err, text_out, text_err, store, document, mcp)
    if variant == "valid":
        keys = [item["object_key"] for item in report["findings"]]
        assert any(key.startswith("system admin/id-") for key in keys)
        assert any(key.startswith("system interface/id-") and key.endswith("/http") for key in keys)


def test_names_outside_the_allowlist_are_unverified_without_a_snippet():
    text = fake.with_account(fake.export_text(), system_admin=True)
    text = text.replace("edit POOL_APP\n", 'edit "Pool With Space"\n')
    text = text.replace("set trusted-hosts 192.0.2.27/32 ::1/128", "set trusted-hosts secret-host")
    _a, findings, states = live_states(text)
    assert states["fortiadc.lb.pool-no-health-check"] == ("not-evaluated", "redacted-or-unverified-value")
    assert states["fortiadc.mgmt.trusted-hosts-open"] == ("not-evaluated", "redacted-or-unverified-value")
    assert "Pool With Space" not in repr(findings) and "secret-host" not in repr(findings)


def test_repeated_family_and_unverified_factory_input_are_action_gaps():
    text = fake.with_account(fake.export_text(), system_admin=True)
    text = with_binding(text, 'set local-cert-group "bad group"')
    _a, _f, states = live_states(text)
    status = states["fortiadc.tls.factory-certificate"]
    assert status == ("not-evaluated", "redacted-or-unverified-value")
    assert not checks_fortiadc.inherent_gap("fortiadc.tls.factory-certificate", status[1])
    repeated = fake.with_account(fake.export_text(), system_admin=True).replace(
        "edit POOL_APP\n", "edit POOL_APP\nnext\nedit POOL_APP\n", 1)
    _a, _f, states = live_states(repeated)
    assert states["fortiadc.lb.pool-single-member"] == ("not-evaluated", "redacted-or-unverified-value")


def test_factory_suffix_uses_identifiers_and_is_stable_for_the_same_binding():
    text = with_binding(fake.with_account(fake.export_text(), system_admin=True), "set local-cert-group GroupOne")
    _a, _f, first = live_states(text)
    _a, _f, second = live_states(text)
    reason = first["fortiadc.tls.factory-certificate"][1]
    assert reason == second["fortiadc.tls.factory-certificate"][1]
    assert reason.startswith("factory-provenance-unproven:id-") and "GroupOne" not in reason
    assert checks_fortiadc.inherent_gap("fortiadc.tls.factory-certificate", reason)


def test_identity_failure_text_and_refusal_text_stay_out_of_errors(tmp_path, capsys, monkeypatch):
    status = b"Version: FortiADC-KVM v7.6.7,build0676 " + CANARIES["name"].encode() + b"\nVersion: x\n"
    fake.install(tmp_path, monkeypatch, {"get system status": status, "show full-configuration": canary_export()})
    inv, vault = fake.write_inputs(tmp_path)
    code = cli.main(["collect", "--inventory", str(inv), "--vault", str(vault), "--device", "adc-a", "--tenant", "t1"])
    out, err = capsys.readouterr()
    assert code == cli.EXIT_ERROR
    assert_clean(out, err)


@pytest.mark.parametrize("complete", [True, False])
def test_review_sarif_discards_local_digests(tmp_path, monkeypatch, capsys, complete):
    body = canary_export()
    if not complete:
        body = body[:body.rfind("\n", 0, len(body) // 2) + 1]
    _code, out, _err, store, _database = outputs(tmp_path, capsys, monkeypatch, body)
    report = json.loads(out)
    digest = hashlib.sha256(body.encode()).hexdigest()
    assert report["snapshot_sha256"] == report["collection"]["snapshot_sha256"] == digest
    assert digest in store
    marker = dataclasses.replace(RULES[0], id="fortiadc.snapshot.incomplete", title="snapshot incomplete")
    document = sarif.document(report, [*RULES, marker], "adc-a")
    shared = sarif.render(document)
    response_digest = hashlib.sha256(STATUS).hexdigest()
    assert "snapshot_sha256" not in shared and digest not in shared
    assert "response_sha256" not in shared and response_digest not in shared
    document["runs"][0]["properties"]["devices"][0].update(
        snapshot_sha256=digest, response_sha256=response_digest, collection=report["collection"]
    )
    merged = sarif.render(sarif.merge([("previous.sarif", document)]))
    assert all(value not in merged for value in ("snapshot_sha256", "response_sha256", digest, response_digest))


def test_review_accepted_model_and_digests_do_not_escape_designated_carriers(tmp_path, monkeypatch, capsys):
    model = b"FortiADC-ModelCanary"
    status = STATUS.replace(b"FortiADC-KVM", model, 1)
    body = canary_export()
    _code, out, err, store, _database = outputs(tmp_path, capsys, monkeypatch, body, status=status)
    report = json.loads(out)
    assert not any(item["rule_id"].startswith("fortiadc.scope.") for item in report["findings"])
    assert model.decode() not in out + err + store
    with fortinet_session(fake.target(), fake.Credential()) as session:
        snapshot, events = collect.collect_ssh("adc-a", "fortiadc", fake.HOST, 22, fake.Credential(), fake.KEY_PIN,
                                              session=session)
    audited = fortiadc_audit.audited(fortiadc_audit.check_identity(status), body.encode(), fake.LOGIN)
    shown = repr((audited, snapshot, events))
    assert model.decode() not in shown
    assert snapshot.sha256 not in shown and all(event.response_sha256 not in shown for event in events)


def test_review_evidence_normalizes_complete_multiline_values():
    pytest.importorskip("netops_helper")
    from live import fortiadc_measure

    before = 'config system dns\nset private-key "first\nFirstCanary"\nend\n'
    after = before.replace("FirstCanary", "SecondCanary")
    assert fortiadc_measure.normalized(before) == fortiadc_measure.normalized(after)


def test_review_evidence_serializes_only_redacted_structure(tmp_path, capsys):
    pytest.importorskip("netops_helper")
    from live import fortiadc_measure
    from types import SimpleNamespace

    before = 'config system interface\nedit ObjectCanary\nset allowaccess https\nnext\nend\n'
    after = before.replace("set allowaccess https", "unset allowaccess")
    views = []
    for label, raw in (("before", before), ("after", after)):
        path = tmp_path / (label + ".json")
        views.append(path)
        path.write_text(json.dumps({
            "version": 2, "normalized_sha256": fortiadc_measure.normalized(raw),
            "lines": raw.count("\n"), "paths": fortiadc_measure.object_paths(l1_fortios.parse(raw)),
        }))
        assert "ObjectCanary" not in path.read_text()
    assert fortiadc_measure.diff(SimpleNamespace(before=views[0], after=views[1])) == 0
    diff = json.loads(capsys.readouterr().out)
    assert len(diff["changed"]) == 1 and "ObjectCanary" not in diff["changed"][0]
    views[0].write_text(views[0].read_text().replace(diff["changed"][0], "config secret/edit ObjectCanary"))
    assert fortiadc_measure.diff(SimpleNamespace(before=views[0], after=views[1])) == 3
    assert "ObjectCanary" not in capsys.readouterr().out


def test_review_scope_comparison_distinguishes_empty_set_from_unset():
    pytest.importorskip("netops_helper")
    from live import fortiadc_measure

    left = l1_fortios.parse("config system interface\nedit port\nset allowaccess\nnext\nend\n")
    right = l1_fortios.parse("config system interface\nedit port\nunset allowaccess\nnext\nend\n")
    assert fortiadc_measure._view(left) != fortiadc_measure._view(right)


def test_review_scope_refuses_merged_administrator_reference(tmp_path, capsys, monkeypatch):
    pytest.importorskip("netops_helper")
    from live import fortiadc_measure
    from types import SimpleNamespace

    full = fake.with_account(fake.export_text(), system_admin=True)
    marker = "edit " + fake.LOGIN + "\n"
    start = full.index(marker)
    end = full.index("next\n", start) + len("next\n")
    duplicate = full[:end] + full[start:end] + full[end:]

    def session(args, login, password_file):
        body = duplicate if password_file == "reference" else full
        fake.install(tmp_path, monkeypatch, {"get system status": STATUS, "show full-configuration": body})
        return fortinet_session(fake.target(), fake.Credential())

    monkeypatch.setattr(fortiadc_measure, "_session", session)
    args = SimpleNamespace(login=fake.LOGIN, password_file="collection", admin_login=fake.LOGIN,
                           admin_password_file="reference")
    assert fortiadc_measure.scope(args) == 3
    assert json.loads(capsys.readouterr().out)["result"] == "unverified"


@pytest.mark.parametrize("section,field", [
    ("router ospf\nconfig ospf-interface", "authentication-text"),
    *[("system global", field) for field in (
        "acme-eab-key-hmac", "auth-password", "auth-password-l1", "auth-password-l2",
        "auth-server-secret", "authentication-key", "authkey", "authpasswd",
        "aws-api-key", "azure-api-key", "captcha-secret-key", "ddns-password",
        "eab-key-hmac", "eap-password", "enckey", "est-http-password", "est-srp-password",
        "group-authentication-secret", "group-password", "http-password", "key-string", "keytab",
        "ldap-password", "login-passwd", "login-password", "logon-password", "mfa-password",
        "passphrase", "passwd-value", "passwd1", "passwd2", "passwd3", "password2", "password3",
        "password4", "password5", "pre-shared-key", "preshared-key", "private-data-encryption-key",
        "private-key-password", "privatekey", "proxy-password", "psksecret", "psksecret-remote",
        "secondary-secret", "scep-password", "sso-password", "tertiary-secret", "uploadpass",
        "alicloud-access-key-secret", "apcfg-auto-cert-est-http-password",
        "apcfg-auto-cert-scep-password", "apcfg-lte-auth-password", "auth-string",
        "ble-rtls-server-token", "cloud-authentication-access-key", "connection-request-password",
        "cups-api-key", "ddns-key", "fortipresence-secret", "gck-private-key",
        "inter-controller-key", "n-mhae-key", "openai-api-key", "openai-api-key-part2", "pin-init",
        "policy-saskey", "ppk-secret", "pptp-password", "rsso-secret", "sae-password",
        "sae-private-key", "sam-cwp-password", "sam-password", "sam-private-key-password",
        "secondary-key", "seed", "server-key", "sim-pin", "sim1-pin", "sim1-pin-code", "sim2-pin",
        "sim2-pin-code", "sip-password", "ssh-hsk-password", "tc-api-key", "tertiary-key",
        "vcenter-password", "wan-port-auth-password", "wifi-key", "wifi-passphrase",
        "wifi-private-key-password",
    )],
])
def test_review_fortiadc_secret_names_keep_structure_and_normalize_values(section, field):
    pytest.importorskip("netops_helper")
    from live import fortiadc_measure
    from netops_core.plugins.ft.disclosure import config_fortiadc
    from netops_helper import configuration

    before = f"config {section}\nset {field} SyntheticCredentialOne\n" + "end\n" * (1 + section.count("\n"))
    after = before.replace("SyntheticCredentialOne", "SyntheticCredentialTwo")
    policy = config_fortiadc.policy_for(config_fortiadc.SUPPORTED, configuration=config_host)
    content, hidden, count = configuration.redact(before, (), "all", policy=policy)
    public = content.page(0, content.total)[0]
    assert public == before.replace("SyntheticCredentialOne", "<REDACTED:credential#1>").replace("\nset ", "\n    set ")
    assert not len(hidden) and count == 1
    assert content.sha256 == fortiadc_measure.normalized(before) == fortiadc_measure.normalized(after)


def test_review_fortiadc_reference_fields_remain_public():
    pytest.importorskip("netops_helper")
    from live import fortiadc_measure
    from netops_core.plugins.ft.disclosure import config_fortiadc
    from netops_helper import configuration

    before = (
        "config router ospf\nconfig ospf-interface\n"
        "    set authentication text\n    set authentication-md5 MD5Profile\nend\nend\n"
        "config user radius\n    set auth-type pap\nend\n"
        "config system time ntp\nconfig ntp-server\n    set key-id 42\n    set key-type sha256\nend\nend\n"
        "config system certificate local\n    set private-key-file KeyFileName\nend\n"
        "config system sdn-connector\n    set aws-accesskey SyntheticAccessKeyId\n"
        "    set oci-cert CertificateObject\nend\n"
        "config global-dns-server general\n    set certificate DNSCertificate\nend\n"
        "config user saml-sp\n    set local-cert SAMLCertificate\nend\n"
        "config load-balance profile\nconfig mysql-sharding\n    set key PartitionColumn\nend\nend\n"
        "config load-balance pool\nconfig pool_member\n    set pool_member_cookie RoutingCookie\nend\nend\n"
        'config load-balance persistence\n    set cookie-custom-attr-value "SameSite=Strict"\nend\n'
        "config system health-check\n    set password-type user-password\nend\n"
    )
    policy = config_fortiadc.policy_for(config_fortiadc.SUPPORTED, configuration=config_host)
    content, hidden, count = configuration.redact(before, (), "all", policy=policy)
    assert content.page(0, content.total)[0] == before
    assert not len(hidden) and count == 0
    assert fortiadc_measure.normalized(before) != fortiadc_measure.normalized(before.replace("KeyFileName", "OtherFile"))


@pytest.mark.parametrize("name_first", [False, True])
def test_review_fortiadc_rewrite_masks_only_credential_header_values(name_first):
    pytest.importorskip("netops_helper")
    from live import fortiadc_measure
    from netops_core.plugins.ft.disclosure import config_fortiadc
    from netops_helper import configuration

    lines = ["    set header-name Authorization\n", '    set header-value "Bearer SyntheticCredentialOne"\n']
    if not name_first:
        lines.reverse()
    before = (
        "config load-balance content-rewriting\nedit protected\n" + "".join(lines)
        + "next\nedit ordinary\n    set header-value BranchWest\n    set header-name X-Branch\nnext\n"
        + 'edit inline\n    set header-value "X-Branch: BranchEast"\nnext\nend\n'
    )
    after = before.replace("SyntheticCredentialOne", "SyntheticCredentialTwo")
    policy = config_fortiadc.policy_for(config_fortiadc.SUPPORTED, configuration=config_host)
    content, hidden, count = configuration.redact(before, (), "all", policy=policy)
    assert content.page(0, content.total)[0] == before.replace("SyntheticCredentialOne", "<REDACTED:credential#1>")
    assert not len(hidden) and count == 1
    assert content.sha256 == fortiadc_measure.normalized(before) == fortiadc_measure.normalized(after)
