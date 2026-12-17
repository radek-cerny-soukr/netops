"""Parity of the FortiOS plugin with the Helper's operational and schema reads."""
from functools import partial

import pytest

from netops_core import fortios, inputs, platforms, schema
from netops_core.plugins.ft.read import fortios_monitoring as monitor, schema_read as reader
from netops_helper import config_fortios, configuration, fortigate_tables, fortios_vdom, read_policy, wifi_parse
from netops_helper import fortios_monitoring as original, schema_read as legacy
from netops_helper.sanitize import redact
from test_fortios_operational_reads import FIRMWARE, FIXTURES, fixture
from test_schema_read import auth, registry


project = partial(monitor.project, station_signal=wifi_parse.fortios_station_signal,
                  lldp_details=fortigate_tables.lldp_details, assign=fortios_vdom.assign)
snapshot = partial(reader.snapshot, fortios=fortios, config_instances=schema.config_instances,
                   config_fortios=config_fortios, community_paths=configuration._SNMP_COMMUNITY_PATHS,
                   redact=redact)
CASES = {
    "admin_sessions": ("admin", "get system admin list"),
    "banned_ip_list": ("banned_ip", "diagnose user banned-ip list"),
    "firmware_partitions": ("flash", "diagnose sys flash list"),
    "certificate_inventory": ("certs", "get vpn certificate local details"),
    "lldp_details": ("lldp", "diagnose lldp rx neighbor details"),
    "dns_proxy_status": ("dns_proxy_live", "diagnose test application dnsproxy 3"),
    "configuration_revisions": ("revisions_live", "execute revision list config"),
    "log_pipeline_stats": ("miglogd_live", "diagnose test application miglogd 6"),
    "fortianalyzer_delivery_stats": ("fgtlogd_live", "diagnose test application fgtlogd 4"),
    "syslog_delivery_stats": ("syslogd_live", "diagnose test application syslogd 4"),
    "fortiguard_service_expiries": ("licenses_live", "get system fortiguard-service status"),
    "forticare_contract_expiries": ("contract_live", "diagnose test update info contract"),
    "local_transceivers": ("transceivers_documented", "get system interface transceiver"),
    "firmware_image_list": ("images", "diagnose fdsm image-list"),
    "firmware_upgrade_matrix": ("matrix", "diagnose fdsm image-upgrade-matrix"),
    "dhcp_reservations": ("show_reserved", "show system dhcp server"),
    "wifi_client_signal": ("station_signal_documented", "diagnose wireless-controller wlac -d sta {mac}"),
    "switch_module_dom": ("fortilink_dom_documented",
                          "diagnose switch-controller switch-info modules status {managed_switch} {port}"),
    "switch_poe_unit_temperature": ("fortilink_poe_temperature_documented",
                                    "diagnose switch-controller switch-info poe summary {managed_switch}"),
}
SLOTS = {
    "wifi_client_signal": {"mac": "00:00:5e:00:53:01"},
    "switch_module_dom": {"managed_switch": "S224EPTF00000000", "port": "port25"},
    "switch_poe_unit_temperature": {"managed_switch": "S108EPTF00000000"},
}


@pytest.mark.parametrize("query", CASES)
def test_operational_projection(query):
    assert monitor.QUERIES == original.QUERIES == CASES.keys()
    name, command = CASES[query]
    params = SLOTS.get(query, {})
    definition = read_policy.read_query_definition("fortinet", query)
    assert tuple(definition.slots) == tuple(params)
    inventory = {definition.slots[k].inventory: (v,) for k, v in params.items()}
    assert read_policy.render_read_query("fortinet", query, params, inventory) == ("fortinet", command.format(**params))
    with pytest.raises(ValueError, match="query parameters must be exactly"):
        read_policy.render_read_query("fortinet", query, {**params, "extra": "x"}, inventory)
    options = dict(parameters=params)
    if query in monitor.FIRMWARE_QUERIES:
        body = (FIRMWARE / (name + ".out")).read_text()
        options.update(identity=("FortiGate-60F", "7.6.8", "3744"))
    elif query == monitor.DHCP_RESERVATIONS_QUERY:
        body = (FIXTURES.parent / "fortigate60f_7.6.9_dhcp_reservations/show_reserved.txt").read_text()
    else:
        body = fixture(name)
    if query == "lldp_details":
        options.update(owners={"lan1": "root", "wan1": "other", "wan2": "other"}, vdom="root")
    # Derived cases omit the last line or the entire response.
    for text in (body, body.rstrip().rpartition("\n")[0], ""):
        assert project(query, text, **options) == original.project(query, text, **options)


def test_refusal_classification():
    assert monitor.ADMIN_REQUIRED == original.ADMIN_REQUIRED
    assert monitor.UNAVAILABLE_FORM_QUERIES == original.UNAVAILABLE_FORM_QUERIES
    assert monitor.WIFI_PERMISSION_ADVICE == original.WIFI_PERMISSION_ADVICE
    command = CASES["configuration_revisions"][1]
    body = "command parse error before 'config'\nCommand fail. Return code -61\n"
    assert monitor.REFUSED_61.search(body)
    for build, expected in (("0251", True), ("0252", False)):
        identity = ("FortiGate-80F", "8.0.2", build)
        assert monitor.syntax_unavailable(command, body, identity) == original.syntax_unavailable(command, body, identity) == expected


@pytest.mark.parametrize("view", ["get", "show"])
def test_schema_projection(tmp_path, view):
    path, _ = registry(tmp_path)
    target = auth()
    binding = partial(reader.binding, inputs=inputs, load=schema.load)
    library = binding(target, path)
    assert library.sha256 == legacy.binding(target, path).sha256
    status = "Version: FortiGate-VM64-KVM v8.0.0,build0167,release\nCurrent virtual domain: root\n"
    assert reader.verify_status(library, status, platforms=platforms) == legacy.verify_status(library, status) == "root"
    section = "firewall address"
    reader.selectors(target, library, section, view, "root", ["one"])
    # Derived from the schema contract's unwrapped address table.
    text = 'config firewall address\n edit "one"\n set comment "visible"\n set password "fixture"\n next\nend\n'
    args = (library, text, section, view, "root", ["one"])
    report = snapshot(*args, current_vdom="root")
    assert report == legacy.snapshot(*args, current_vdom="root")
    assert report["objects"][0]["attributes"] == {"password": ["<REDACTED>"], "comment": ["visible"]}
    for new, old, args in (
        (reader.selectors, legacy.selectors, (target, library, section, "invalid", None, [])),
        (snapshot, legacy.snapshot, args),
        (partial(reader.verify_status, platforms=platforms), legacy.verify_status, (library, status * 2)),
    ):
        with pytest.raises(schema.SchemaError) as before:
            old(*args)
        with pytest.raises(schema.SchemaError) as after:
            new(*args)
        assert str(before.value) == str(after.value)
    path.write_text(path.read_text().replace('"format":', '"format": 1, "format":'))
    with pytest.raises(schema.SchemaError, match="binding cannot be verified"):
        binding(target, path)
