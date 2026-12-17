"""The Fortinet capabilities that the Helper configuration module reads through its plugin host."""

from contextlib import nullcontext

import pytest

from netops_core.api import PluginResources
from netops_core.domain import Operation, Role
from netops_core.registry import Registry
from netops_core.plugins.ft.disclosure import config_profile, config_store
from netops_core.plugins.ft.read import config_compare, config_history

VALUES = {
    "config_profile.snmp_credential": config_profile.snmp_credential,
    "config_profile.cli_secret_positions": config_profile.cli_secret_positions,
    "config_profile.masked_value": config_profile.masked_value,
    "config_profile.public_value": config_profile.public_value,
    "config_profile.stored_words": config_profile.stored_words,
    "config_profile.header_value_continues": config_profile.header_value_continues,
    "config_profile.project_released": config_profile.project_released,
    "config_profile.require_single_vdom": config_profile.require_single_vdom,
    "config_profile.profile_redaction_version": config_profile.profile_redaction_version,
    "config_profile.require": config_profile.require,
    "config_profile.check_scope": config_profile.check_scope,
    "config_profile.SNMP_COMMUNITY_PATHS": config_profile.SNMP_COMMUNITY_PATHS,
    "config_profile.PRIVATE_PEM": config_profile.PRIVATE_PEM,
    "config_profile.HTTP_SCHEME_HEADERS": config_profile.HTTP_SCHEME_HEADERS,
    "config_profile.CREDENTIAL_HASH": config_profile.CREDENTIAL_HASH,
    "config_store.LINE_DIFF_PLATFORMS": config_store.LINE_DIFF_PLATFORMS,
    "config_store.FORTIADC_VISIBILITY_MISMATCH": config_store.FORTIADC_VISIBILITY_MISMATCH,
    "config_compare.capture_metadata": config_compare.capture_metadata,
    "config_compare.comparable_identity": config_compare.comparable_identity,
    "config_compare.FULL_CONTENT_METADATA": config_compare.FULL_CONTENT_METADATA,
    "config_history.Services": config_history.Services,
    "config_history.ADC_ARCHIVE_MAGIC": config_history.ADC_ARCHIVE_MAGIC,
    "config_history.ADC_ARCHIVE_OVERHEAD": config_history.ADC_ARCHIVE_OVERHEAD,
    "config_history.ADC_KEY_FILE": config_history.ADC_KEY_FILE,
}
HISTORY_CALLS = (
    "approve_baseline", "read_saved_bytes", "load_baseline", "history_directory", "history_shape", "retain_history",
    "publish_history", "verify_history_file", "read_history_snapshot", "saved_snapshot_names", "saved_snapshot_text",
    "recent_backups", "comparison_snapshot", "decrypt_archive", "check_policy", "read_projection",
    "seal_archive", "fortiadc_history_enabled", "fortiadc_archive_key")


def call(os, name, request=None):
    resources = PluginResources("edge", services=None)
    with Registry(Role.HELPER).pin(Operation(Role.HELPER, os, name), nullcontext(resources)) as invoke:
        return invoke(request)


@pytest.mark.parametrize("os", ["fortios", "fortiadc"])
@pytest.mark.parametrize("name", sorted(VALUES))
def test_the_helper_reads_the_function_or_the_data_itself(os, name):
    assert call(os, name) is VALUES[name]


@pytest.mark.parametrize("os", ["fortios", "fortiadc"])
@pytest.mark.parametrize("name", HISTORY_CALLS)
def test_the_configuration_history_is_selectable_for_both_products(os, name):
    # No request and no services: the selection is what is tested; a call without `svc` is refused by its handler.
    operations = {operation.name for operation in Registry(Role.HELPER).operations if operation.os == os}
    assert "config_history." + name in operations


def test_the_two_diff_platform_definitions_agree_before_they_are_joined():
    from netops_core.plugins.ft.read import config_read

    assert config_store.LINE_DIFF_PLATFORMS == frozenset(config_read.DIFF_PLATFORMS.values())


def test_the_refused_identity_names_its_platform_besides_its_reason_and_rc():
    from netops_core.plugins.ft.identity.scope import ProductIdentityRefused

    refused = ProductIdentityRefused("fortinet", 1, "identity_refused")
    assert (refused.platform, refused.rc, refused.reason) == ("fortinet", 1, "identity_refused")


def test_the_not_running_texts_of_the_sdwan_health_have_one_definition():
    from netops_core.plugins.ft.read import ssh_page, triage_health, triage_routing

    assert ssh_page.SDWAN_NOT_RUNNING is triage_health.SDWAN_NOT_RUNNING
    assert triage_routing.ssh_page is ssh_page
    assert triage_health.SDWAN_NOT_RUNNING == ("SD-WAN health monitor is not running.", "SD-WAN daemon is not running.")


def test_the_scope_rule_is_selectable_for_the_helper():
    assert call("fortios", "triage_plan.needs_fortios_scope", dict(item={
        "profile": "fortinet", "transport": "https", "query": "system_status"})) is True
