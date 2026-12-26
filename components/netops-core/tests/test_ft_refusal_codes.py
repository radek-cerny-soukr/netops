"""Fortinet refusals without a code of their own name one of the shared codes, chosen by what the operator does next."""
from types import SimpleNamespace as NS

import pytest

from netops_core import api
from netops_core.plugins.ft.adapter import exec_fortiadc
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_core.plugins.ft.plan import fortiadc_management_profiles as management, schema_runtime

CATEGORIES = [
    (api.SNAPSHOT_INCOMPLETE, api.ANSWER_UNREADABLE),
    (api.SNAPSHOT_UNREADABLE, api.ANSWER_UNREADABLE),
    (api.SNAPSHOT_SCOPE_UNSUPPORTED, api.OUTSIDE_PROFILE),
    (api.SNAPSHOT_FIRMWARE_MISMATCH, api.ADMIN_CONFIGURATION_INVALID),
]


@pytest.mark.parametrize("category,code", CATEGORIES)
def test_a_snapshot_refusal_names_the_code_of_its_category(category, code):
    error = api.SnapshotRejected(["snapshot"], category)
    assert error.reason_codes == [code] and error.category == category
    assert api.without_own_code(error)          # a caller may still replace it by its own code


def test_a_snapshot_refusal_with_its_own_code_keeps_it():
    for error, code in ((fortios_redact.UnknownTable(), fortios_redact.UNKNOWN_TABLE),
                        (fortios_redact.SecretUnredacted(), fortios_redact.SECRET_UNREDACTED)):
        assert error.reason_codes == [code]
        assert not api.without_own_code(error)


def test_an_incomplete_schema_audit_is_an_unreadable_answer():
    error = schema_runtime.Incomplete(["audit"], {"rule": "missing"})
    assert error.reason_codes == [api.ANSWER_UNREADABLE] and error.summary == "1 mandatory rules: missing"


@pytest.mark.parametrize("own,expected", [(None, [api.OBJECT_PROTECTED]), (["own_code"], ["own_code"])])
def test_a_protected_name_among_the_affected_objects(own, expected):
    device = NS(protected={"load-balance pool": ["POOL_A"]})
    exec_fortiadc._refuse_protected(device, "real server", "RS", ["POOL_B"], reason_codes=own)
    with pytest.raises(api.Rejected, match="affects protected object pool_a") as caught:
        exec_fortiadc._refuse_protected(device, "real server", "RS", ["pool_a"], reason_codes=own)
    assert caught.value.reason_codes == expected


@pytest.mark.parametrize("routing,answer,code", [
    ("", "", api.OUTSIDE_PROFILE),                      # no content-routing entry is named
    ("ENTRY", "unknown answer", api.ANSWER_UNREADABLE),  # vs_stat does not show the stored pool
])
def test_a_dynamic_virtual_server_tells_configuration_from_a_failed_read(routing, answer, code):
    access = NS(diagnose_query=lambda command: answer)
    attributes = {"content-routing": "enable", "content-routing-list": routing}
    with pytest.raises(api.Rejected, match="selects pools by content routing or schedule") as caught:
        exec_fortiadc._dynamic_pools(access, "VS", attributes)
    assert caught.value.reason_codes == [code]


def test_an_access_service_is_an_error_of_the_request_or_of_the_device_configuration():
    assert management.canonical_access("ssh https") == "https ssh"
    for arguments, code in ((("ssh telnet",), api.VALUE_INVALID),
                            (("ssh telnet", api.OUTSIDE_PROFILE), api.OUTSIDE_PROFILE)):
        with pytest.raises(api.Rejected, match="administrative access service") as caught:
            management.canonical_access(*arguments)
        assert caught.value.reason_codes == [code]
