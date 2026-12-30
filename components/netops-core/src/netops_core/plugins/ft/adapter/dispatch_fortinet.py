"""FortiOS and FortiADC part of the Admin dispatch: the adapter, the snapshot, the kinds and the token evidence.

The role keeps the order of its steps, the journal and the locks. It calls these functions at the place of each
condition, for every platform, and passes what it holds as parameters. A layer is imported only when it is needed, as
the role reads the constants when it is imported.
"""

from __future__ import annotations

ADC_EXECUTION_EXPORTS = ("fortiadc_counter_actions", "fortiadc_admin_session_scope")
FORTIOS_SYSLOG = "log syslogd setting"  # fortios_tab_services.SYSLOG, registered when the registry loads
# a FortiADC clear changes runtime state only; it reads no full export and Admin compares the
# configuration by the local SHA-256 of its four-section snapshot with ENC values masked, not by a device checksum
AUDIT_CLEAR = ("fortiadc.session-clear", "not-evaluated",
               "runtime-only; configuration compared by local SHA-256 of the 4-section Admin snapshot with ENC values"
               " masked")
# The completion of the snapshot text (meta.snapshot_variant) -> the method of the adapter.
SNAPSHOT_METHODS = {"certificates": "with_certificates", "profiles": "with_profiles"}


def platform_adapters(adapters):
    """The adapters of the platforms out of all adapters of the family (the schema adapter is not a platform)."""
    from . import meta

    return {platform: adapters[platform] for platform in meta.FORTIOS_PLATFORMS}


def adapter(platform, schema, adapters):
    """The adapter of a FortiOS or FortiADC operation, None for another platform."""
    from . import meta

    key = meta.adapter_key(platform, schema)
    return None if key is None else adapters[key]


def execution_plan(module):
    """Select the schema adapter only for its own execution binding."""
    if module != "exec_schema_fortios":
        return None
    from ..plan import schema_runtime

    return {"format": schema_runtime.FORMAT}


def is_schema_plan(plan):
    from ..plan import schema_runtime

    return schema_runtime.is_plan(plan)


def snapshot_method(adapter, exec_fortiadc, table):
    """The method with which the FortiADC adapter completes the snapshot text; None leaves the text as it is."""
    from . import meta

    return SNAPSHOT_METHODS.get(meta.snapshot_variant(meta.FORTIADC if adapter is exec_fortiadc else None, table))


def _token_revocation(runtime, adapter, record, plan, removed, *, exec_fortios, host):
    from . import meta

    if adapter is exec_fortios:
        meta.token_revocation(host(), runtime, record, plan, removed)


def counted_kinds():
    """The kinds without a safeguard on the device whose started changes count in the limits."""
    from ..plan import fortiadc_certificate_import as certificates, fortios_scoped_actions

    return fortios_scoped_actions.QUARANTINE_KIND, certificates.KIND
