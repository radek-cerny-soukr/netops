from __future__ import annotations

import pytest

from netops_core.platforms import ALIASES, PLATFORMS, PlatformError, normalize

NOT_TEXT = (None, 1, True, 1.5, [], {}, (), b"fortios", "", "   ")


@pytest.mark.parametrize("name", PLATFORMS)
def test_canonical_name_is_returned_unchanged(name):
    assert normalize(name) == name


@pytest.mark.parametrize("alias", sorted(ALIASES))
def test_alias_is_mapped_to_the_canonical_name(alias):
    assert normalize(alias) == ALIASES[alias]


def test_fortinet_is_the_alias_of_fortios():
    assert normalize("fortinet") == "fortios"


def test_every_alias_points_at_a_canonical_name():
    for alias, canonical in ALIASES.items():
        assert canonical in PLATFORMS
        assert alias not in PLATFORMS


def test_the_access_point_platform_is_canonical_and_has_no_alias():
    assert "ruckus_unleashed" in PLATFORMS
    assert normalize("ruckus_unleashed") == "ruckus_unleashed"
    assert normalize(" Ruckus_Unleashed ") == "ruckus_unleashed"
    assert "ruckus_unleashed" not in ALIASES


def test_the_application_delivery_platform_is_canonical_and_distinct_from_fortios():
    assert "fortiadc" in PLATFORMS
    assert normalize("fortiadc") == "fortiadc"
    assert normalize(" FortiADC ") == "fortiadc"
    assert "fortiadc" not in ALIASES
    assert normalize("fortiadc") != normalize("fortinet")
    assert normalize("fortinet") == "fortios"


def test_names_are_unique():
    assert len(set(PLATFORMS)) == len(PLATFORMS)


@pytest.mark.parametrize(
    "value",
    ("FortiOS", "  fortios  ", "\tFORTIOS\n", "Fortinet", "EXOS", " Extreme_Switch_Engine "),
)
def test_case_and_surrounding_whitespace_do_not_matter(value):
    assert normalize(value) in PLATFORMS


@pytest.mark.parametrize(
    "value",
    ("fortiswitch2", "ios", "nxos", "junos", "eos", "extreme", "forti os", "cisco-ios", "linux2"),
)
def test_unknown_name_is_refused(value):
    with pytest.raises(PlatformError) as caught:
        normalize(value)
    message = str(caught.value)
    assert message.endswith("got " + type(value).__name__)
    assert "fortios" in message
    assert "juniper_junos_els" in message
    assert "ruckus_unleashed" in message
    assert "fortiadc" in message


@pytest.mark.parametrize("value", NOT_TEXT)
def test_value_that_is_not_text_is_refused(value):
    with pytest.raises(PlatformError) as caught:
        normalize(value)
    assert str(caught.value).endswith("got " + type(value).__name__)


def test_refusal_lists_the_aliases():
    with pytest.raises(PlatformError) as caught:
        normalize("fortigate")
    message = str(caught.value)
    for alias in ALIASES:
        assert alias in message


def test_fortiswitch_is_an_auditor_only_platform():
    # A FortiLink-managed FortiSwitch is read by the Auditor through its FortiGate controller; it
    # is a valid inventory platform but no Helper or Admin platform.
    assert normalize("FortiSwitch") == "fortiswitch"
    assert "fortiswitch" not in PLATFORMS


def test_inventory_and_catalog_views_preserve_role_boundaries():
    from netops_core import platforms as p

    assert PLATFORMS == (
        "fortios", "exos", "fabric_engine", "linux", "cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos",
        "juniper_junos", "juniper_junos_els", "ruckus_unleashed", "ruckus_zoneflex", "fortiadc",
    )
    assert p.AUDITOR_PLATFORMS == ("fortiswitch",)
    assert list(ALIASES.items()) == [
        ("fortinet", "fortios"), ("extreme_exos", "exos"), ("extreme_switch_engine", "exos"),
        ("extreme_fabric_engine", "fabric_engine"), ("fabric engine", "fabric_engine"),
        ("voss", "fabric_engine"), ("vsp", "fabric_engine"),
    ]
    assert list(p.PRODUCT_HARDWARE.items()) == [
        ("fortiadc", ("FortiADC-",)), ("fortios", ("FortiGate-", "FortiWiFi-")),
    ]
    assert p.HELPER_INVENTORY == ("fortios", "exos", *PLATFORMS[2:])
    assert tuple(p.HELPER_CATALOGS) == ("linux", "fortinet", "fortios", "exos", "extreme_exos",
                                        "extreme_switch_engine", "fabric_engine", "extreme_fabric_engine",
                                        "fabric engine", "voss", "vsp", *PLATFORMS[4:])
    for name in (*PLATFORMS, *ALIASES):
        os = normalize(name)
        assert p.HELPER_CATALOGS[name] == {"fortios": "fortinet"}.get(os, os)
    assert tuple(p.ADMIN_PROFILES.items()) == (
        ("fortios", "fortios"), ("exos", "exos"), ("eos", "arista_eos"), ("ios", "cisco_ios"),
        ("iosxe", "cisco_xe"), ("fortiadc", "fortiadc"), ("nxos", "cisco_nxos"),
        ("junos", "juniper_junos"), ("ruckus", "ruckus_unleashed"), ("fabric_engine", "fabric_engine"),
        ("ruckus_zoneflex", "ruckus_zoneflex"), ("linux", "linux"),
    )
    assert list(p.AUDITOR_CATALOGS.items()) == [
        ("arista-eos", ("arista_eos",)), ("cisco-ios", ("cisco_ios", "cisco_xe")),
        ("cisco-nxos", ("cisco_nxos",)), ("exos", ()), ("fabric-engine", ("fabric_engine", "voss")),
        ("fortiadc", ()), ("fortios", ()), ("fortiswitch", ()),
        ("juniper-junos", ("juniper_junos", "juniper_junos_els")), ("linux", ()),
        ("ruckus", ("ruckus_unleashed", "ruckus_zoneflex")),
    ]
    with pytest.raises(PlatformError):
        normalize("fortiextender")


def test_manifest_is_immutable_and_points_to_role_catalog_keys():
    from dataclasses import FrozenInstanceError
    from netops_core import platforms as p

    assert tuple(p.MANIFEST) == PLATFORMS + p.AUDITOR_PLATFORMS
    for os, spec in p.MANIFEST.items():
        assert spec.os == os and spec.vendor and spec.family and spec.version_format
        assert spec.auditor in p.AUDITOR_CATALOGS
        assert spec.helper == p.HELPER_CATALOGS.get(os)
        if spec.admin:
            assert p.ADMIN_PROFILES[spec.admin] == os
    with pytest.raises(FrozenInstanceError):
        p.MANIFEST["exos"].vendor = "other"
    with pytest.raises(TypeError):
        p.MANIFEST["exos"] = None


def test_core_does_not_import_role_packages():
    import ast
    from pathlib import Path
    from netops_core import platforms

    forbidden = {"netops_admin", "netops_helper", "netops_auditor"}
    for path in Path(platforms.__file__).parent.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.Import):
                assert not forbidden.intersection(alias.name.split(".")[0] for alias in node.names), path
            elif isinstance(node, ast.ImportFrom):
                assert (node.module or "").split(".")[0] not in forbidden, path


def test_distinct_os_even_with_the_same_catalog_version_and_model():
    from netops_core import platforms as p

    for left, right in (("cisco_ios", "cisco_xe"), ("juniper_junos", "juniper_junos_els"),
                        ("ruckus_unleashed", "ruckus_zoneflex")):
        assert p.device_identity(left, "26.2R1.7", "device").key != p.device_identity(
            right, "26.2R1.7", "device").key
    assert p.device_identity("juniper_junos", "26.2R1.7").build is p.NO_BUILD
    assert p.device_identity("fortios", "8.0.3").build is None
    assert p.device_identity("fortios", "8.0.3").version == "8.0.3"


def test_session_and_controller_are_separate_from_device_equivalence():
    from netops_core import platforms as p

    switch = p.device_identity("fortiswitch", "8.0.2 build0107", "FortiSwitch-224E-POE")
    extender = p.device_identity("fortiextender", "8.0.1 build058", "101F")
    assert (switch.build, extender.build) == ("0107", "058")
    controller = p.device_identity("fortinet", "8.0.3 build0253", "FortiGate-80F")
    first = p.SessionIdentity("first", object(), switch, controller)
    second = p.SessionIdentity("second", object(), switch, controller)
    assert first.session is not second.session and first != second
    assert first.key == second.key == (controller.key, switch.key)
    assert first.key != p.SessionIdentity("first", first.session, extender, controller).key
    for other in (None, p.device_identity("fortios", "8.0.3 build0253"),
                  p.device_identity("fortios", "8.0.3 build0253", "FortiGate-80F-POE"),
                  p.device_identity("fortios", "8.0.2 build0253", controller.model),
                  p.device_identity("fortios", "8.0.3 build00253", controller.model)):
        assert first.key != p.SessionIdentity("first", first.session, switch, other).key


def test_explicit_build_keeps_its_width_and_must_be_text():
    from netops_core import platforms as p

    parsed = p.device_identity("fortios", "8.0.3 build0253")
    assert parsed.key == p.device_identity("fortinet", "8.0.3", build="0253").key
    assert parsed.key != p.device_identity("fortios", "8.0.3", build="253").key
    assert parsed.key != p.device_identity("fortios", "8.0.3").key
    with pytest.raises(TypeError):
        p.device_identity("fortios", "8.0.3", build=253)
    with pytest.raises(ValueError):
        p.device_identity("exos", "33.7.1.6", build="32")


def test_every_alias_of_the_one_table_leads_to_exactly_one_os():
    """xt-id (d): each inventory alias normalizes to one OS and no canonical ID is an alias of another OS; the Auditor
    aliases lead to one catalogue; the public Auditor ID and the catalogue key come from the same table; an unknown
    value is not normalized."""
    from netops_core import platforms as p

    owners = {}
    for spec in p.MANIFEST.values():
        for alias in spec.aliases:
            assert alias not in owners and alias not in p.MANIFEST, alias
            owners[alias] = spec.os
    assert owners == p.ALIASES
    for alias, os in owners.items():
        assert normalize(alias) == os
        assert normalize(alias.upper()) == os
    for os in (*p.PLATFORMS, *p.AUDITOR_PLATFORMS):
        assert normalize(os) == os
    for old, new in (("extreme_exos", "exos"), ("extreme_switch_engine", "exos"), ("voss", "fabric_engine"),
                     ("vsp", "fabric_engine"), ("extreme_fabric_engine", "fabric_engine"),
                     ("fabric engine", "fabric_engine")):
        assert normalize(old) == new
    # Helper: the canonical profile exos, the former ID only an input alias.
    assert p.MANIFEST["exos"].helper == "exos" and "extreme_exos" not in p.HELPER_INVENTORY
    assert p.HELPER_CATALOGS["exos"] == p.HELPER_CATALOGS["extreme_exos"] == "exos"
    # Auditor: catalogue key fabric-engine (rule ID prefix) <-> public ID fabric_engine, both from the table.
    assert p.AUDITOR_IDS["fabric-engine"] == "fabric_engine" and p.AUDITOR_RULES["fabric_engine"] == "fabric-engine"
    assert all(p.AUDITOR_IDS[key] == key for key in p.AUDITOR_CATALOGS if key != "fabric-engine")
    auditor = [(alias, key) for key, names in p.AUDITOR_CATALOGS.items() for alias in names]
    assert len(auditor) == len(dict(auditor))
    assert all(p.MANIFEST[alias].auditor == key for alias, key in auditor if alias in p.MANIFEST)
    for unknown in ("fabric-engine", "switch-engine", "extreme-exos", "voss2", "", " "):
        with pytest.raises(PlatformError):
            normalize(unknown)
