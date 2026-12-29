"""Admin 1.0.14 registry slots and profile validation.

The slots are tested through the FortiOS table registry and profile loader, the operator command line
(netops_admin.cli.main) and the reason code catalogue with its documentation. See test_areg_mcp.py for MCP.
"""
from __future__ import annotations

from netops_core import api as plugin_api
import json
import re
import sys
import types
from pathlib import Path

import pytest
from fake_fortios import FakeFortiOS
from test_execute import make_runtime

from netops_admin import changeset, cli, plugin_host, profiles, slots
from netops_admin.profiles import check_secret_profiles
from netops_core.plugins.ft.plan import fortios_tables
from netops_core.plugins.ft.plan.fortios_tables import RegistryError, TableHooks
from netops_core.plugins.ft.identity import fortios as l1_fortios

cisco_routing = plugin_host.cisco_layer("plan.cisco_routing")

junos = plugin_host.family_layer("junos", "plan.junos")

DOCS = Path(__file__).resolve().parents[3] / "docs" / "admin-configuration.md"
USERS, SNMP, NTP, NTPSERVER = "user local", "system snmp user", "system ntp", "system ntp/ntpserver"
SNMP_COMMUNITY = "system snmp community"
TESTED = "7.6.8 build3744"


# ------------------------------------------------------------------------------------------------ table registry

def test_changeset_step_has_no_default_and_must_be_a_bool():
    with pytest.raises(TypeError):
        TableHooks(USERS)  # noqa: the slot has no default
    for value in (1, 0, None, "true"):
        with pytest.raises(RegistryError, match="changeset_step must be true or false"):
            fortios_tables.build({"fortios_tab_policy": {USERS: TableHooks(USERS, changeset_step=value)}})
    for value in (True, False):
        registry = fortios_tables.build({"fortios_tab_policy": {USERS: TableHooks(USERS, changeset_step=value)}})
        assert registry[USERS].changeset_step is value


def test_the_1_0_13_tables_are_changeset_steps():
    fortios_tables.reset()
    try:
        assert set(fortios_tables.all_tables()) == fortios_tables.PLANNED_TABLES | {"system admin"}
        # the tables of 1.0.13 are steps; vault-backed profiles use a separate undo
        af34 = {"vpn ipsec phase1-interface", "wireless-controller vap", "user local", "user group", "system snmp user"}
        sdwan = {"system sdwan", "system sdwan/members", "system sdwan/health-check", "system sdwan/service"}
        management = {"system admin", "system accprofile", "system api-user"}
        separate = {"system snmp sysinfo", SNMP_COMMUNITY, "webfilter urlfilter/entries",
                    "wireless-controller wtp", "wireless-controller wtp-profile"}
        for table in fortios_tables.all_tables():
            assert fortios_tables.changeset_step(table) is (
                table not in af34 | sdwan | management | separate | {NTP, NTPSERVER}), table
        # a table outside the registry is decided by its profile and operation kind
        assert fortios_tables.changeset_step("firewall address") is None
        assert fortios_tables.changeset_step(None) is None
    finally:
        fortios_tables.reset()


def test_secret_and_managed_attribute_slots_are_validated():
    def build(**fields):
        fields.setdefault("changeset_step", False)
        return fortios_tables.build({"fortios_tab_policy": {USERS: TableHooks(USERS, **fields)}})

    assert build(secret_attrs=("passwd",))[USERS].secret_attrs == ("passwd",)
    with pytest.raises(RegistryError, match="not a changeset step"):
        build(secret_attrs=("passwd",), changeset_step=True)
    with pytest.raises(RegistryError, match="cannot also be excluded"):
        build(secret_attrs=("passwd",), excluded=("passwd*",))
    for value in (["passwd"], ("passwd", "passwd"), ("",), "passwd"):
        with pytest.raises(RegistryError, match="secret_attrs must be a tuple"):
            build(secret_attrs=value)
    with pytest.raises(RegistryError, match="managed_attrs must be a tuple"):
        build(managed_attrs=("trusted*", "trusted*"))
    with pytest.raises(RegistryError, match="only for an object table"):
        fortios_tables.build({"fortios_tab_services": {NTP: TableHooks(NTP, changeset_step=False, kind="singleton",
                                                                       managed_attrs=("ntpsync",))}})
    item = build(managed_attrs=("trusted*", "ip6-trusted*"))[USERS]
    assert fortios_tables.managed_names(item, ("trusted1", "ip6-trusted10", "accprofile", "password")) == \
        frozenset(("trusted1", "ip6-trusted10"))
    plain = build()[USERS]
    assert fortios_tables.managed_names(plain, ("a", "b")) == frozenset(("a", "b"))


def _hook(*_args, **_kwargs):
    return None


def test_a_nested_table_below_a_singleton_brings_its_own_hooks():
    def ntp(**child):
        return {"fortios_tab_services": {
            NTP: TableHooks(NTP, changeset_step=False, kind="singleton"),
            NTPSERVER: TableHooks(NTPSERVER, changeset_step=False, kind="nested", parent=(NTP, "ntpserver"), **child),
        }}

    with pytest.raises(RegistryError, match="needs the hooks entries, render, readback_command, readback_parse"):
        fortios_tables.build(ntp())
    with pytest.raises(RegistryError, match="needs the hooks readback_parse"):
        fortios_tables.build(ntp(entries=_hook, render=_hook, readback_command=_hook))
    registry = fortios_tables.build(ntp(entries=_hook, render=_hook, readback_command=_hook, readback_parse=_hook))
    assert registry[NTPSERVER].parent == (NTP, "ntpserver")


def test_the_plan_reads_the_singleton_section_as_the_parent_of_its_child(monkeypatch):
    child = TableHooks(NTPSERVER, changeset_step=False, kind="nested", parent=(NTP, "ntpserver"), entries=_hook,
                       render=_hook, readback_command=_hook, readback_parse=_hook, excluded=("authentication",))
    registry = fortios_tables.build({"fortios_tab_services": {
        NTP: TableHooks(NTP, changeset_step=False, kind="singleton"), NTPSERVER: child}})
    monkeypatch.setattr(plugin_host.native("admin.fortios_tables"), "_registry", registry)
    root = l1_fortios.parse("config system ntp\n    set ntpsync enable\n    set type custom\n"
                            "    set authentication enable\n    config ntpserver\n        edit 1\n"
                            '            set server "192.0.2.123"\n        next\n    end\nend\n')
    snapshot = types.SimpleNamespace(root=root)
    section = root.section(NTP)
    entry = section.section("ntpserver").entries["1"]
    assert fortios_tables._read_nodes(snapshot, child, "-:1", entry) == [entry, section]
    # the singleton is the parent only under the key -; an excluded attribute of the singleton refuses the plan
    assert fortios_tables._read_nodes(snapshot, child, "x:1", entry) == [entry]
    with pytest.raises(plugin_api.Rejected) as caught:
        fortios_tables.plan_scope(snapshot, child, None, "update", "-:1", entry, {})
    assert caught.value.reason_codes == [fortios_tables.SCOPE_CODE]
    assert "authentication" in caught.value.reasons[0]


# ------------------------------------------------------------------------------------------ profile secret-ref

def secret_attribute(name="passwd-ref", **fields):
    data = {"type": "secret-ref", "default": None, "required_on_create": True, "update": False, "unset": False,
            "referenced_update": False, "writes": name[:-4], "length": [6, 128], "alphabet": "fortios-printable"}
    data.update(fields)
    return data


def secret_profile(table=USERS, attributes=None, platform="fortios"):
    attributes = attributes or {"status": {"type": "text", "default": "enable", "required_on_create": False,
                                           "update": True, "unset": False, "referenced_update": True,
                                           "max_length": 7, "pattern": "^(enable|disable)$"},
                                "passwd-ref": secret_attribute()}
    return {"platform": platform, "table": table, "versions": [TESTED], "ops": ["create", "update"],
            "key_pattern": "^[a-z][a-z0-9-]{0,34}$", "protected_keys": [], "attributes": attributes, "fixed": {},
            "volatile": [], "reserved_values": {}, "inverse_identity_changes": {},
            "rollback_evidence": "A-REG slot test profile, not shipped", "measured": False}


def test_a_secret_ref_attribute_names_what_it_writes_and_its_value_rules():
    parsed = profiles.parse_profile(secret_profile())
    attribute = parsed.attributes["passwd-ref"]
    assert (attribute.type, attribute.writes, attribute.length, attribute.alphabet) == \
        ("secret-ref", "passwd", (6, 128), "fortios-printable")
    assert parsed.attributes["status"].writes is None
    assert "secret-ref" in profiles.ATTRIBUTE_TYPES


@pytest.mark.parametrize(("change", "message"), [
    ({"update": True}, "written on create only"),
    ({"unset": True, "required_on_create": False}, "written on create only"),
    ({"referenced_update": True}, "written on create only"),
    ({"default": "x"}, "written on create only"),
    ({"forbidden_values": ["abcdef"]}, "written on create only"),
    ({"writes": "password"}, "writes passwd"),
    ({"length": [0, 10]}, "length"),
    ({"length": [6, 129]}, "length"),
    ({"length": [10, 6]}, "length"),
    ({"length": [True, 10]}, "length"),
    ({"alphabet": "any"}, "alphabet"),
])
def test_a_secret_ref_is_written_on_create_only_within_its_rules(change, message):
    attributes = {"passwd-ref": secret_attribute(**change)}
    with pytest.raises(profiles.ProfileError, match=message):
        profiles.parse_profile(secret_profile(attributes=attributes))


def test_secret_ref_fields_and_platform_are_bound_to_the_type():
    text = {"type": "text", "default": None, "required_on_create": False, "update": True, "unset": True,
            "referenced_update": True, "max_length": 8, "writes": "x"}
    with pytest.raises(profiles.ProfileError, match="only for secret-ref"):
        profiles.parse_profile(secret_profile(attributes={"comment": text}))
    with pytest.raises(profiles.ProfileError, match="must end with -ref"):
        profiles.parse_profile(secret_profile(attributes={"passwd": secret_attribute("passwd", writes="passw")}))
    with pytest.raises(profiles.ProfileError, match="require a supported vault-backed profile"):
        profiles.parse_profile(secret_profile(platform="eos"))
    exos_profile = profiles.parse_profile(secret_profile(platform="exos"))
    with pytest.raises(RegistryError, match="exos_aaa declares none"):
        check_secret_profiles({("exos", exos_profile.table): exos_profile})
    with pytest.raises(profiles.ProfileError, match="fixed or volatile"):
        profiles.parse_profile(dict(secret_profile(), volatile=["passwd"]))


def test_secret_values_follow_the_alphabet_and_length():
    printable = profiles.parse_profile(secret_profile()).attributes["passwd-ref"]
    assert profiles.secret_value_valid(printable, "Abc-123_!#")
    for value in ('abc"def', "abc\\def", "abc?def", "abc def", "abcde", "x" * 129, "abcdéf", None, b"abcdefg"):
        assert not profiles.secret_value_valid(printable, value), value
    wpa = profiles.parse_profile(secret_profile(table="wireless-controller vap", attributes={
        "passphrase-ref": secret_attribute("passphrase-ref", length=[8, 64], alphabet="wpa-passphrase")})
    ).attributes["passphrase-ref"]
    assert profiles.secret_value_valid(wpa, "a" * 8) and profiles.secret_value_valid(wpa, "b" * 63)
    assert profiles.secret_value_valid(wpa, "0123456789abcdefABCDEF" * 2 + "0" * 20)
    assert not profiles.secret_value_valid(wpa, "g" * 64) and not profiles.secret_value_valid(wpa, "a" * 7)
    text = profiles.parse_profile(secret_profile()).attributes["status"]
    assert not profiles.secret_value_valid(text, "enable")


def test_the_registry_and_the_profiles_agree_on_the_secret_attributes(monkeypatch):
    def install(**tables):
        monkeypatch.setattr(plugin_host.native("admin.fortios_tables"), "_registry", fortios_tables.build({"fortios_tab_policy": tables}))

    users = profiles.parse_profile(secret_profile())
    # The test checks the rule on profiles without registered secret references.
    shipped = {identity: profile for identity, profile in profiles.load_profiles().items()
               if not any(item.type == "secret-ref" for item in profile.attributes.values())}
    loaded = dict(shipped)
    loaded[("fortios", USERS)] = users
    install(**{USERS: TableHooks(USERS, changeset_step=False, secret_attrs=("passwd",))})
    check_secret_profiles(loaded)
    install(**{USERS: TableHooks(USERS, changeset_step=False, secret_attrs=("passwd", "auth-pwd"))})
    with pytest.raises(RegistryError, match="write passwd, the table registers auth-pwd, passwd"):
        check_secret_profiles(loaded)
    install()
    with pytest.raises(RegistryError, match="needs a registered FortiOS table"):
        check_secret_profiles(loaded)
    install(**{SNMP: TableHooks(SNMP, changeset_step=False, secret_attrs=("auth-pwd",))})
    with pytest.raises(RegistryError, match="without a profile"):
        check_secret_profiles(shipped)
    # the loader applies the check to the shipped profiles: a secret-ref exactly where a table registers one
    fortios_tables.reset()
    secret_tables = {profile.table for profile in profiles.load_profiles().values()
                     if profile.platform in ("fortios", "exos")
                     and any(item.type == "secret-ref" for item in profile.attributes.values())}
    exos_aaa = plugin_host.xt_layer("plan.exos_aaa")
    assert secret_tables == ({table for table in fortios_tables.all_tables() if fortios_tables.secret_attrs(table)}
                             | set(exos_aaa.SECRET_TABLES))
    assert secret_tables == {"vpn ipsec phase1-interface", "wireless-controller vap", "user local", SNMP, SNMP_COMMUNITY,
                             *exos_aaa.SECRET_TABLES}


def test_the_loader_refuses_a_shipped_secret_ref_without_its_table(monkeypatch):
    real = profiles.parse_profile

    def parse(data):
        parsed = real(data)
        if (parsed.platform, parsed.table) == ("fortios", "firewall address"):
            return real(dict(data, attributes=dict(data["attributes"], **{"passwd-ref": secret_attribute()})))
        return parsed

    monkeypatch.setattr(profiles, "parse_profile", parse)
    fortios_tables.reset()
    with pytest.raises(RegistryError, match="needs a registered FortiOS table"):
        profiles.load_profiles()


@pytest.mark.parametrize(("attributes", "message"), [
    ({"status"}, "secret-ref attributes write none"),
    ({"status", "passwd", "passwd-ref"}, "secret-ref target is also declared: passwd"),
])
def test_the_loader_refuses_mismatched_and_double_declared_secret_attributes(
        tmp_path, monkeypatch, attributes, message):
    document = secret_profile()
    document["attributes"]["passwd"] = dict(document["attributes"]["status"])
    document["attributes"] = {name: document["attributes"][name] for name in attributes}
    directory = tmp_path / "profiles"
    directory.mkdir()
    shipped = (entry for _, _, _, entry in profiles.profile_sources())
    # The role catalog checks of the loader need its Cisco routing and Junos tables.
    required = cisco_routing.profile_keys() | {("junos", table) for table in (*junos.ADMIN_PROFILES, junos.srx.VPN)}
    for entry in shipped:
        if entry.name.endswith(".json"):
            content = entry.read_bytes()
            candidate = json.loads(content)
            if (candidate["platform"], candidate["table"]) in required:
                (directory / entry.name).write_bytes(content)
    (directory / "fortios-secret-test.json").write_text(json.dumps(document), encoding="utf-8")
    # The loader also reads the profiles of the P/xt plan layer: give it an empty directory, so only tmp_path loads.
    plan = plugin_host.xt_layer("plan")
    (tmp_path / "plan" / "profiles").mkdir(parents=True)
    monkeypatch.setattr(profiles.resources, "files",
                        lambda package: tmp_path / "plan" if package is plan else tmp_path)
    monkeypatch.setattr(plugin_host, "profile_files", lambda: ())
    monkeypatch.setattr(plugin_host.native("admin.fortios_tables"), "_registry", fortios_tables.build({
        "fortios_tab_policy": {USERS: TableHooks(USERS, changeset_step=False, secret_attrs=("passwd",))},
    }))
    with pytest.raises(RegistryError, match=message):
        profiles.load_profiles()


# ------------------------------------------------------------------------------------------ slots and changeset

def test_the_reason_code_catalogue_names_its_owner_and_the_changeset_codes():
    owners = {"AF1", "AF2", "AF3", "AF4", "AF5", "AF6", "AF7", "B3", "M0", "U1b", "E15",
              "EOS identity", "EOS SNMPv3", "EOS maintenance"}
    assert set(slots.REASON_CODES.values()) == owners
    assert all(re.fullmatch(r"[a-z][a-z0-9_]*[a-z0-9]", code) for code in (*slots.REASON_CODES, *slots.DETAIL_CODES))
    assert len(changeset.CODES) == 11 and len(set(changeset.CODES)) == 11
    assert all(code.startswith("changeset_") and slots.REASON_CODES[code] == "M0" for code in changeset.CODES)
    assert {code for code, owner in slots.REASON_CODES.items() if owner == "M0"} == {*changeset.CODES,
                                                                                    "undo_capacity_low"}
    for code in ("secret_object_changed", "secret_object_active", "secret_undo_hash_required"):
        assert slots.REASON_CODES[code] == "AF4"
    assert slots.REASON_CODES["fortiadc_audit_unreadable"] == "U1b"
    assert not set(slots.ONESHOT_RETIRED_CODES) & set(slots.REASON_CODES)


def test_kinds_results_and_step_exclusions():
    assert slots.SECRET_KINDS == ("secret-create", "secret-remove")
    assert slots.SECRET_REMOVE_RESULTS == ("removed", "not_removed")
    assert set(slots.ONESHOT_ACTIONS) == set(profiles.ACTIONS)
    assert {"save", "clear", "port-bounce", "poe-cycle", "system-reboot", "secret-create", "secret-remove"} <= \
        set(changeset.STEP_UNSUPPORTED_KINDS)
    assert changeset.STEP_UNSUPPORTED_OPS == ("save", "clear", "execute", "failover", "reboot", "checkpoint", "upgrade")
    assert changeset.step_request_id("m1-segment-2026", 2) == "m1-segment-2026:02"
    for good in ("abcde", "m1-segment-202611251200", "A.b_c-9", "x" * 60):
        assert changeset.ID_PATTERN.fullmatch(good)
    for bad in ("abcd", "x" * 61, "a b c d e", "../etc", "abcd:e"):
        assert not changeset.ID_PATTERN.fullmatch(bad)
    assert changeset.UNDO_REQUEST_ID.fullmatch("undo-" + "0" * 32)
    assert not changeset.UNDO_REQUEST_ID.fullmatch("undo-" + "0" * 32 + "-2")
    assert (changeset.MIN_STEPS, changeset.MAX_STEPS, changeset.MAX_FILE_BYTES) == (2, 8, 65536)


def test_the_order_note_claims_no_transaction():
    text = changeset.ORDER_NOTE.lower()
    assert "not atomic" in text and "only on request" in text
    for phrase in ("transaction", "all or nothing", "automatic rollback", "rolled back automatically"):
        assert phrase not in text
    assert text.count("atomic") == text.count("not atomic")


@pytest.mark.parametrize(("command", "document", "code"), [
    ("preview", {"result": "ready"}, 0), ("preview", {"result": "rejected"}, 3),
    ("apply", {"result": "confirmed", "record_persisted": True}, 0), ("apply", {"result": "unknown"}, 7),
    ("apply", {"result": "confirmed", "record_persisted": False}, 7), ("apply", {"result": "rejected"}, 3),
    ("undo", {"result": "reverted"}, 0), ("undo", {"result": "revert-failed"}, 4), ("undo", {"result": "unknown"}, 7),
    ("undo", {"result": "ready"}, 0), ("status", {"changeset_id": "abcde", "result": "unknown"}, 0),
    ("status", {"result": "unknown-operation", "reason_codes": ["changeset_not_found"]}, 3), ("list", {}, 0),
    ("apply", {"result": "something-else"}, 7),
])
def test_exit_status_of_the_operator_command(command, document, code):
    assert changeset.exit_code(command, document) == code


def test_the_implementation_is_absent_and_a_partial_one_is_a_build_error(monkeypatch):
    monkeypatch.delattr(changeset, "run", raising=False)
    monkeypatch.delattr(changeset, "cli", raising=False)
    monkeypatch.setitem(sys.modules, "netops_admin.changeset.run", None)
    assert changeset.implementation() is None
    run = types.ModuleType("netops_admin.changeset.run")
    command = types.ModuleType("netops_admin.changeset.cli")
    monkeypatch.setitem(sys.modules, "netops_admin.changeset.run", run)
    monkeypatch.setitem(sys.modules, "netops_admin.changeset.cli", None)
    with pytest.raises(ModuleNotFoundError, match=r"netops_admin\.changeset\.cli"):
        changeset.implementation()
    monkeypatch.setitem(sys.modules, "netops_admin.changeset.cli", command)
    with pytest.raises(ImportError, match="run.preview"):
        changeset.implementation()
    for name in changeset.ENTRY_POINTS["run"]:
        setattr(run, name, lambda *args, **kwargs: {})
    with pytest.raises(ImportError, match="cli.run"):
        changeset.implementation()
    command.run = lambda runtime, args: {}
    found = changeset.implementation()
    assert found.run is run and found.cli is command


# ------------------------------------------------------------------------------------------- operator command

def test_the_operator_command_is_absent_without_the_implementation(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(changeset, "implementation", lambda: None)
    for argv in (["changeset", "list", "--config", str(tmp_path / "c.json")], ["changeset", "--help"]):
        with pytest.raises(SystemExit) as caught:
            cli.main(argv)
        assert caught.value.code == 2
    error = capsys.readouterr().err
    assert "invalid choice" in error and "changeset" in error


@pytest.fixture
def operator(tmp_path, monkeypatch):
    runtime = make_runtime(tmp_path, FakeFortiOS())
    seen = []
    answers = {}

    def run(given, args):
        seen.append((given, args))
        return answers.get(args.changeset_command, {"result": "ready"})

    monkeypatch.setattr(changeset, "implementation", lambda: types.SimpleNamespace(
        run=None, cli=types.SimpleNamespace(run=run)))
    import netops_admin.config
    monkeypatch.setattr(netops_admin.config, "load_config", lambda path: runtime.config)
    monkeypatch.setattr(cli, "build_runtime", lambda config, **keywords: runtime)
    return runtime, seen, answers


def test_the_operator_subcommands_and_their_exit_status(operator, tmp_path, capsys):
    runtime, seen, answers = operator
    config, document = str(tmp_path / "config.json"), str(tmp_path / "changeset.json")
    answers.update({"apply": {"result": "unknown", "stopped_at": 2, "record_persisted": True},
                    "status": {"result": "unknown-operation", "reason_codes": ["changeset_not_found"]},
                    "undo": {"result": "revert-failed"}, "list": {"changesets": []}})
    assert cli.main(["changeset", "preview", document, "--config", config]) == 0
    assert seen[-1][0] is runtime and seen[-1][1].file == Path(document)
    assert json.loads(capsys.readouterr().out)["result"] == "ready"
    assert cli.main(["changeset", "apply", document, "--expect-changeset-sha256", "a" * 64, "--config", config]) == 7
    assert seen[-1][1].expect_changeset_sha256 == "a" * 64
    assert cli.main(["changeset", "status", "abcde", "--steps", "--config", config]) == 3
    status_runtime, args = seen[-1]
    assert args.steps is True and status_runtime.config is runtime.config and status_runtime is not runtime
    assert cli.main(["changeset", "undo", "abcde", "--reason", "back", "--expect-changeset-undo-sha256", "b" * 64,
                     "--config", config]) == 4
    answers["undo"] = {"result": "ready"}
    assert cli.main(["changeset", "undo", "abcde", "--reason", "back", "--preview", "--interrupted",
                     "--config", config]) == 0
    assert seen[-1][1].interrupted is True and seen[-1][1].preview is True
    assert cli.main(["changeset", "list", "--config", config]) == 0
    capsys.readouterr()


def test_the_operator_command_refuses_malformed_calls(operator, tmp_path, capsys):
    runtime, seen, answers = operator
    config = str(tmp_path / "config.json")
    calls = len(seen)
    assert cli.main(["changeset", "undo", "abcde", "--reason", "back", "--expect-changeset-undo-sha256", "b" * 64,
                     "--interrupted", "--config", config]) == 3
    refused = json.loads(capsys.readouterr().out)
    assert refused["result"] == "rejected" and refused["reason_codes"] == ["changeset_input_invalid"]
    for argv in (["changeset", "undo", "abcde", "--reason", "back", "--config", config],
                 ["changeset", "undo", "abcde", "--reason", "back", "--preview", "--expect-changeset-undo-sha256",
                  "b" * 64, "--config", config],
                 ["changeset", "apply", "file.json", "--config", config],
                 ["changeset", "preview", "file.json"]):
        with pytest.raises(SystemExit) as caught:
            cli.main(argv)
        assert caught.value.code == 2
    assert len(seen) == calls
    capsys.readouterr()


# ------------------------------------------------------------------------------------------------ documentation

def test_every_code_founded_by_a_reg_is_documented():
    if not DOCS.is_file():
        pytest.skip("the monorepo documentation is not part of this tree")
    text = DOCS.read_text(encoding="utf-8")
    documented = set()
    for row in re.findall(r"^\| (`[a-z_]+`(?:, `[a-z_]+`)*) \|", text, re.MULTILINE):
        documented.update(re.findall(r"`([a-z_]+)`", row))
    assert set(slots.REASON_CODES) <= documented
    for code in slots.DETAIL_CODES:
        assert "`%s`" % code in text


def test_the_documentation_describes_fortiadc_audit_and_unconfirmed_secret_changes():
    if not DOCS.is_file():
        pytest.skip("the monorepo documentation is not part of this tree")
    text = DOCS.read_text(encoding="utf-8")
    fortiadc = text.split("## FortiADC pool member\n", 1)[1].split("\n## ", 1)[0]
    audit = fortiadc.split("**Configuration audit before and after a change.**", 1)[1].split("\n\n", 1)[0]
    for phrase in ("`fortiadc_audit_unreadable`", "`audit finding`", "`audit unavailable`", "`audit incomplete`",
                   "`fortiadc.session-clear`", "`not-evaluated`", "`factory-provenance-unproven`", "`audit_passed`",
                   "`compensation_recovery_pending`"):
        assert phrase in audit, phrase
    row = next(line for line in text.splitlines() if line.startswith("| `secret_readback_unverified`"))
    assert "`unknown`" in row and "confirmed creation and a verified object identity" in row


def test_the_documentation_describes_one_shot_device_blocking_and_recovery():
    if not DOCS.is_file():
        pytest.skip("the monorepo documentation is not part of this tree")
    text = DOCS.read_text(encoding="utf-8")
    for code, condition in (
        ("action_up_failed", "For an off/on action"),
        ("action_effect_unverified", "this also covers missing acknowledgement or unverified power restoration"),
        ("action_interrupted", "could not confirm the action from the journal and fresh readback"),
    ):
        row = next(line for line in text.splitlines() if line.startswith(f"| `{code}`"))
        assert condition in row
        assert "`unknown`" in row and "blocks further changes to the device" in row and "readback" in row
        assert "(#one-shot-port-action-recovery)" in row
    recovery = text.split("### One-shot port action recovery\n", 1)[1].split("\n### ", 1)[0]
    assert "the block applies to the FortiGate device entry" in recovery
    assert "lift the block with `admin unblock`" in recovery
    assert "`admin_unblock_preview`" in recovery
    assert "Lifting the block leaves the recorded result `unknown`" in recovery
    assert "NX-OS port bounce still uses its timed checkpoint safeguard" in recovery
