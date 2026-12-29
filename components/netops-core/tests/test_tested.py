import pytest

from netops_core import tested


def test_listed_version_is_tested_without_a_message():
    result = tested.support("FortiOS", "7.6.8 build3744", ["7.6.8 build3744", "8.0.2 build0251"])
    assert result == {"status": "tested", "platform": "FortiOS", "device_version": "7.6.8 build3744", "model": None,
                      "tested_versions": ["7.6.8 build3744", "8.0.2 build0251"], "message": None}
    assert tested.is_tested(result) and tested.valid(result)


@pytest.mark.parametrize("version", ["7.6.9 build3800", "7.6.8 build3745", "7.6.8", "8.0.2 build0251 "])
def test_any_other_version_is_untested_exact_string_comparison(version):
    result = tested.support("FortiOS", version, ["7.6.8 build3744", "8.0.2 build0251"], function="triage_health")
    assert result["status"] == "untested" and result["device_version"] == version
    # No qualifying sentence for an untested version
    assert result["message"] is None
    assert not tested.is_tested(result) and tested.valid(result)


def test_model_is_compared_only_when_the_list_names_it():
    pairs = [("FortiGate-60F", "7.6.8 build3744"), ("FortiGate-80F", "8.0.2 build0251")]
    assert tested.support("FortiOS", "7.6.8 build3744", pairs, model="FortiGate-60F")["status"] == "tested"
    other = tested.support("FortiOS", "7.6.8 build3744", pairs, model="FortiGate-80F")
    assert other["status"] == "untested" and other["model"] == "FortiGate-80F" and other["message"] is None
    assert other["tested_versions"] == ["FortiGate-60F 7.6.8 build3744", "FortiGate-80F 8.0.2 build0251"]
    assert tested.support("ExtremeXOS", "33.7.1.6", ["33.7.1.6"], model="X435-8P-4S")["status"] == "tested"


@pytest.mark.parametrize("version", [None, ""])
def test_unreadable_version_is_unknown(version):
    result = tested.support("ExtremeXOS", version, ["33.7.1.6"])
    assert result["status"] == "unknown" and result["device_version"] is None
    assert "could not be read" in result["message"] and tested.valid(result)


@pytest.mark.parametrize("listed", [[], [""], [("model",)], [3]])
def test_a_function_needs_tested_versions(listed):
    with pytest.raises(ValueError):
        tested.support("FortiOS", "7.6.8 build3744", listed)


@pytest.mark.parametrize("damage", [
    {"status": "maybe"}, {"tested_versions": "7.6.8"}, {"message": 3}, {"extra": 1}, {"platform": None},
    {"status": "tested", "message": "text"},
])
def test_valid_rejects_damaged_structures(damage):
    result = tested.support("FortiOS", "7.6.9 build1", ["7.6.8 build3744"])
    assert not tested.valid(dict(result, **damage))
    assert not tested.valid(None) and not tested.valid([])


def test_untested_support_without_a_message_and_a_stored_message_are_valid():
    """A new untested structure has no message; a plan stored by 1.0.13 keeps its message."""
    result = tested.support("FortiOS", "7.6.9 build1", ["7.6.8 build3744"])
    assert result["message"] is None and tested.valid(result)
    assert tested.valid(dict(result, message="FortiOS 7.6.9 build1 is not among the versions ..."))
    assert not hasattr(tested, "MESSAGE")


@pytest.mark.parametrize(("platform", "version", "model", "expected"), [
    ("cisco_ios", "15.9(3)M12", "IOSv", "tested"),
    ("cisco_ios", "15.2(7)E", "WS-C2960", "untested"),
    ("cisco_ios", None, None, "unknown"),
    ("arista_eos", "4.36.1F", "cEOSLab", "tested"),
    ("arista_eos", "4.36.1F", "DCS-7050SX3", "untested"),
    ("arista_eos", "4.36.1F", None, "untested"),
    ("fabric_engine", "FEGNS3.9.3.1.0.GA", "5520-24T", "tested"),
])
def test_device_firmware_uses_the_platform_registry(platform, version, model, expected):
    result = tested.device_firmware(platform, version, model)
    assert result["status"] == expected
    assert result["device_version"] == version
    if expected != "unknown":
        assert result["message"] is None


def test_platforms_without_firmware_evidence_do_not_warn():
    assert tested.device_firmware("linux", "6.12.111") is None


def test_historical_firmware_is_independent_of_release_qualification():
    for version, status in (("8.0.3 build0253", "tested"), ("8.0.3 build253", "untested"), (None, "unknown")):
        result = tested.device_firmware("fortios", version, "FortiGate-80F")
        assert result["status"] == status
        assert result["tested_versions"] == [
            "7.6.8 build3744", "7.6.9 build3752", "8.0.2 build0251", "8.0.3 build0253"]


# Ordered connection evidence captured before moving the comparison to identities.
_CONNECTIONS = {
    "fortios": ("7.6.8 build3744", "7.6.9 build3752", "8.0.2 build0251", "8.0.3 build0253"),
    "fortiadc": ("7.6.7 build0676", "7.6.8 build0711"),
    "exos": ("33.6.1.14", "33.7.1.6", "33.7.1.6-patch1-11",
             ("5320-48T-8XE-SwitchEngine", "33.7.1.6-patch1-32"),
             ("4220-12P-4X-SwitchEngine", "33.7.1.6-patch1-32")),
    "fabric_engine": (("5520-24T", "FEGNS3.9.3.1.0.GA"), ("5320-48T-8XE", "9.3.3.0.GA"),
                      ("4220-12P-4X", "9.3.3.0.GA")),
    "cisco_ios": ("15.9(3)M12", "15.2(20200924:215240)"),
    "cisco_xe": ("17.18.2",),
    "cisco_nxos": ("9.3(12)",),
    "arista_eos": (("cEOSLab", "4.36.1F"), ("cEOSLab", "4.36.1F-48405728.4361F")),
    "juniper_junos": ("26.2R1.7",),
    "juniper_junos_els": ("26.2R1.7",),
    "ruckus_unleashed": ("200.15.6.212 build 27",),
    "ruckus_zoneflex": (("7055", "104.0.0.0.1347"),),
}


@pytest.mark.parametrize("os,entry", [(os, item) for os, items in _CONNECTIONS.items() for item in items])
def test_connection_evidence(os, entry):
    model, build = (None, entry) if isinstance(entry, str) else entry
    shown = [item if isinstance(item, str) else " ".join(item) for item in _CONNECTIONS[os]]
    for version, device, status in (
        (build, model, "tested"),
        (build, None, "untested" if model else "tested"),
        (build, "other", "untested" if model else "tested"),
        ("other", model, "untested"),
        (None, model, "unknown"),
    ):
        message = None if version else (
            f"the {os} version of the device could not be read; tested versions: {', '.join(shown)}.")
        expected = dict(status=status, platform=os, device_version=version, model=device,
                        tested_versions=shown, message=message)
        assert tested.device_firmware(os, version, device) == expected
        assert tested.identity_support(os, version, device) == expected


def test_connection_identity_scope():
    from netops_core.platforms import MANIFEST

    assert set(_CONNECTIONS) == set(tested.VERIFIED_FIRMWARE) == set(MANIFEST) - {"linux", "fortiswitch"}
    for os in MANIFEST:
        rows = tested.identities(os)
        assert tuple((row.model, row.build) if row.model else row.build for row in rows) == _CONNECTIONS.get(os, ())
        assert all(row.os == os and row.function is None for row in rows)
        assert tested.identities(os, "parse_status") == ()
        if not rows:
            assert tested.identity_support(os, "other") is None


@pytest.mark.parametrize("function", ["", "config_read", "configuration backup"])
def test_role_function_label_does_not_affect_identity(function):
    result = tested.support("Arista EOS", "4.36.1F", [("cEOSLab", "4.36.1F")],
                            model="cEOSLab", function=function)
    assert tested.is_tested(result) and tested.valid(result)


# The Fortinet declaration (P/ft) read through podpora-api and the registry.
_FORTINET_CONNECTIONS = {key: _CONNECTIONS[key] for key in ("fortios", "fortiadc")}
_FORTIADC_READS = ("config_read", "triage_slb", *(f"fortios_diagnostics {recipe} for FortiADC" for recipe in (
    "ping", "traceroute", "nslookup", "http_probe", "health_check_verify", "packet_capture", "disk_usage", "ntp_status",
    "admin_sessions")))
_FORTIADC_TABLES = ("load-balance pool", "load-balance real-server", "load-balance virtual-server/rollout",
                    "log setting global_remote", "router static", "system dns", "system health-check",
                    "system interface", "system snmp user", "system snmp user/lifecycle", "system time ntp")
_IPSEC = ("vpn ipsec phase2-interface", "vpn ipsec phase1-interface")


def test_core_holds_no_fortinet_build():
    import ast
    from pathlib import Path

    source = Path(tested.__file__).read_text(encoding="utf-8")
    constants = {node.value for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Constant)}
    assert not constants & {"fortios", "fortiadc", "fortiswitch"}
    assert not {build for builds in _FORTINET_CONNECTIONS.values() for build in builds} & constants


def test_the_fortinet_plugin_declares_its_tested_identities():
    from netops_core import registry
    from netops_core.api import TestedIdentity
    from netops_core.plugins import ft

    from netops_core.plugins import ar, cs, ju, lx, xt
    from netops_core.plugins.xt.identity.tested_builds import CONNECTION

    registered = registry.tested_identities()
    rows = tuple(row for row in registered if row.os in _FORTINET_CONNECTIONS)
    extreme = tuple(row for row in registered if row.os in ("exos", "fabric_engine"))
    linux = tuple(row for row in registered if row.os == "linux")
    ruckus = tuple(row for row in registered if row.os in ("ruckus_unleashed", "ruckus_zoneflex"))
    arista = tuple(TestedIdentity("arista_eos", build, model) for model, build in _CONNECTIONS["arista_eos"])
    juniper = tuple(TestedIdentity(os, build) for os in ("juniper_junos", "juniper_junos_els")
                    for build in _CONNECTIONS[os])
    assert ar.identities() == arista
    assert ju.identities() == juniper
    cisco = tuple(TestedIdentity(os, build) for os in ("cisco_ios", "cisco_xe", "cisco_nxos")
                  for build in _CONNECTIONS[os])
    assert len(cisco) == 4 and cs.identities() == cisco
    assert registered == rows + extreme + linux + ruckus + arista + juniper + cisco
    assert linux == lx.identities()
    assert rows == ft.identities()
    assert CONNECTION == {os: _CONNECTIONS[os] for os in ("exos", "fabric_engine")}
    assert extreme == xt.identities() == tuple(
        TestedIdentity(os, entry) if isinstance(entry, str) else TestedIdentity(os, entry[1], entry[0])
        for os, entries in CONNECTION.items() for entry in entries)
    assert [(row.os, row.build) for row in rows if row.function is None] == [
        (os, build) for os, builds in _FORTINET_CONNECTIONS.items() for build in builds]
    assert [row for row in rows if row.os == "fortiadc" and row.function] == [
        TestedIdentity("fortiadc", build, None, "admin_profile:" + table)
        for table in _FORTIADC_TABLES for build in _CONNECTIONS["fortiadc"]] + [
        TestedIdentity("fortiadc", build, "FortiADC-KVM", function)
        for function in _FORTIADC_READS for build in _CONNECTIONS["fortiadc"]] + [
        TestedIdentity("fortiadc", "7.6.7 build0676", "FortiADC-KVM", "config_read:" + section)
        for section in ("load-balance content-routing", "load-balance schedule-pool", "system schedule-group")]
    assert [row for row in rows if row.os == "fortios" and row.function] == [
        TestedIdentity("fortios", build, None, f"admin_profile:{table}:update")
        for table in _IPSEC for build in ("7.6.9 build3752", "8.0.3 build0253")]
    assert all(row.model is None for row in rows if not row.function or row.function.startswith("admin_profile:"))
    # the role declaration carries the same rows, so a role-local plugin answers like the fixed list
    from netops_core.domain import Role

    assert ft.declaration(Role.HELPER).identities == rows
    assert xt.declaration(Role.HELPER).identities == extreme


def test_verified_firmware_is_derived_from_the_declarations_in_release_order():
    import runpy

    # The derivation keeps the release order, also after other tests of the same process.
    assert list(tested.VERIFIED_FIRMWARE.items()) == list(_CONNECTIONS.items())
    # Release tooling runs tested.py outside the package: the same dict in the same order.
    assert list(runpy.run_path(tested.__file__)["VERIFIED_FIRMWARE"].items()) == list(_CONNECTIONS.items())


@pytest.mark.parametrize("table", _FORTIADC_TABLES)
def test_query_of_a_declared_function_by_build(table):
    function = "admin_profile:" + table
    builds = _CONNECTIONS["fortiadc"]
    assert tuple(row.build for row in tested.identities("fortiadc", function)) == builds
    for build in builds:
        for model in (None, "FortiADC-KVM", "other"):
            assert tested.identity_support("fortiadc", build, model, function)["status"] == "tested"
    for other in ("7.6.7 build0677", "7.6.8 build0700", "7.6.9 build0711"):
        assert tested.identity_support("fortiadc", other, None, function)["status"] == "untested"
    assert tested.identity_support("fortiadc", None, None, function)["status"] == "unknown"
    assert tested.identities("fortios", function) == ()
    assert tested.identity_support("fortiadc", "7.6.7 build0676", None, function + ":update") is None


@pytest.mark.parametrize("table", _IPSEC)
def test_query_of_a_declared_operation(table):
    function = f"admin_profile:{table}:update"
    builds = ["7.6.9 build3752", "8.0.3 build0253"]
    assert [row.build for row in tested.identities("fortios", function)] == builds
    for build in builds:
        result = tested.identity_support("fortios", build, "FortiGate-60F", function)
        assert result == dict(status="tested", platform="fortios", device_version=build, model="FortiGate-60F",
                              tested_versions=builds, message=None)
    assert tested.identity_support("fortios", "7.6.8 build3744", None, function)["status"] == "untested"
    assert tested.identities("fortios", f"admin_profile:{table}:create") == ()


def test_query_of_a_declaration_with_model_and_build(monkeypatch):
    from netops_core import registry
    from netops_core.api import TestedIdentity

    declared = registry.tested_identities()
    rows = (*declared, TestedIdentity("fortios", "8.0.3 build0253", "FortiGate-80F", "sample"),
            TestedIdentity("fortios", "7.6.9 build3752", None, "sample"))
    monkeypatch.setattr(registry, "tested_identities", lambda: rows)
    assert tested.identities("fortios", "sample") == rows[-2:]
    for build, model, status in (
        ("8.0.3 build0253", "FortiGate-80F", "tested"),       # model + build
        ("8.0.3 build0253", None, "untested"),                # missing model: the row names one
        ("8.0.3 build0253", "FortiGate-VM64", "untested"),    # another model
        ("7.6.9 build3752", None, "tested"),                  # a row without a model: build only
        ("7.6.9 build3752", "FortiGate-60F", "tested"),
        ("8.0.2 build0251", "FortiGate-80F", "untested"),
        (None, "FortiGate-80F", "unknown"),
    ):
        result = tested.identity_support("fortios", build, model, "sample")
        assert result["status"] == status, (build, model)
        assert result["tested_versions"] == ["FortiGate-80F 8.0.3 build0253", "7.6.9 build3752"]
    # connection evidence is unchanged by function rows
    assert [row.build for row in tested.identities("fortios")] == list(_CONNECTIONS["fortios"])
