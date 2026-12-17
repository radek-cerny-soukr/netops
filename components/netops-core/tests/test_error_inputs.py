"""Invalid settings and transport data must stay out of diagnostics."""
import json

import pytest

from netops_core import (audit, completeness, config, domain_model, hostkey, inventory, legacy_ssh, platforms,
                         ssh, transport_rest, transport_sftp, transport_ssh)
from netops_core.api import CollectError
from netops_core.plugins.ft.audit import collect_adc
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_core.plugins.ft.plan import fortios

MARK = "CORE_INPUT_CANARY"


@pytest.mark.parametrize("check, args, error", [
    (hostkey.checked_pin, (MARK,), hostkey.HostKeyError),
    (hostkey.fingerprint_of, ([MARK],), hostkey.HostKeyError),
    (hostkey.known_hosts_file, (None, "row\n" + MARK), hostkey.HostKeyError),
    (hostkey._checked_host, ("user@" + MARK,), hostkey.HostKeyError),
    (hostkey._checked_port, (MARK,), hostkey.HostKeyError),
    (hostkey.keyscan_argv, ("host", 22, 10, MARK), hostkey.HostKeyError),
    (ssh._checked_command, ("line\n" + MARK,), ssh.SshError),
    (ssh._checked_host, ("user@" + MARK,), ssh.SshError),
    (ssh._checked_login, ("user:" + MARK,), ssh.SshError),
    (ssh._checked_client_path, ("path", "bad " + MARK), ssh.SshError),
    (ssh._named_askpass, ("/missing/" + MARK,), ssh.SshError),
    (ssh._checked_port, (MARK,), ssh.SshError),
    (ssh._checked_timeout, (MARK,), ssh.SshError),
    (ssh._checked_capture, (MARK,), ssh.SshError),
    (transport_sftp._checked_remote_path, ("/../" + MARK,), ssh.SshError),
    (transport_rest.checked_text, ("source", [MARK]), CollectError),
    (transport_rest.checked_budget, (MARK,), CollectError),
    (transport_rest.checked_tls_fingerprint, (MARK,), CollectError),
    (transport_ssh.checked_platform, (MARK, {}), CollectError),
    (completeness.missing_by_header, ([], ["config " + MARK], "fortios", "config ", ""), CollectError),
    (legacy_ssh.checked, (MARK,), legacy_ssh.LegacySshError),
    (platforms.normalize, (MARK,), platforms.PlatformError),
    (domain_model._checked_text, ("device", "name", [MARK]), inventory.InventoryError),
    (domain_model._checked_address, ("device", MARK), inventory.InventoryError),
    (domain_model._checked_port, ("device", MARK), inventory.InventoryError),
    (domain_model._checked_choice, ("device", "role", MARK, ("edge",)), inventory.InventoryError),
    (audit.Recorder, ("audit.log", MARK), audit.AuditFieldError),
    (audit._checked_count, ("segment_bytes", MARK, 1), audit.AuditFieldError),
])
def test_invalid_input_is_absent_from_the_error(check, args, error):
    with pytest.raises(error) as caught:
        check(*args)
    assert MARK not in str(caught.value)


def test_inventory_version_cannot_echo_a_document(tmp_path):
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps({"devices": [], "version": {"data": MARK}}))
    with pytest.raises(inventory.InventoryError) as caught:
        inventory.load(path)
    assert MARK not in str(caught.value)


class EmptySnapshot:
    root = fortios.parse_snapshot("")

    def entries(self, table):
        return {}


def test_service_refusal_omits_port_input():
    reasons = fortios.service_prechecks(EmptySnapshot(), "service", {"tcp-portrange": "65536 " + MARK})
    assert len(reasons) == 1 and "tcp-portrange" in reasons[0] and MARK not in reasons[0]


def test_route_refusal_omits_invalid_prefix():
    with pytest.raises(fortios.Rejected, match="not a prefix") as caught:
        fortios.route6_prechecks(EmptySnapshot(), "1", {"dst": MARK}, None, {})
    assert MARK not in str(caught.value)


def test_plan_refusal_names_only_the_type_of_a_non_string_key():
    assert fortios_redact.plan_refusal(None, None, {(MARK,): "value"}, configuration=None) == ["tuple"]


def test_admin_alias_refusal_omits_input():
    def require(condition, message, **kwargs):
        if not condition:
            raise ValueError(message)

    with pytest.raises(ValueError, match="inventory alias") as caught:
        config.check_admin_device(MARK + "!", {}, allowed=set(), platforms=(), require=require, shown=str)
    assert MARK not in str(caught.value)


@pytest.mark.parametrize("event,fields,field", [
    ([MARK], {}, "event"),
    ("read", {"status": MARK}, "status"),
    ("read", {"operation_id": MARK}, "operation_id"),
])
def test_audit_refusal_omits_input(tmp_path, event, fields, field):
    recorder = audit.Recorder(tmp_path / "audit.log", "admin")
    with pytest.raises(audit.AuditFieldError, match=field) as caught:
        recorder.record(event, **fields)
    assert MARK not in str(caught.value)
    assert not recorder.path().exists()


def test_missing_sections_reports_only_the_bytes_type():
    with pytest.raises(CollectError) as caught:
        collect_adc.fortios_missing_sections(MARK.encode(), ("system global",))
    assert str(caught.value) == "text must be a string, got bytes"
