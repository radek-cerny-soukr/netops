"""Compatibility exports for Admin callers of the registered Fortinet adapter."""
from netops_admin import plugin_host
from netops_admin.errors import SnapshotRejected

__getattr__ = plugin_host.shim("fortios_redact", "fortios",
    services={
        "_credential_pair": 'configuration',
        "_hidden_values": 'configuration',
        "_log_unknown_table": 'configuration',
        "_mask_header_value": 'configuration',
        "_secret_value": 'configuration',
        "_table_name": 'configuration',
        "mask_text": 'configuration',
        "node_redacted": 'configuration',
        "plan_refusal": 'configuration',
        "public_bytes": 'configuration',
        "public_text": 'configuration',
        "redact": 'configuration',
        "scrub": 'configuration',
        "secret_name": 'configuration',
    })

_redacted = plugin_host.exports("fortios_redact").contains_redaction


class UnknownTable(SnapshotRejected):
    def __init__(self):
        error = __getattr__("UnknownTable")()
        super().__init__(error.reasons, error.category)
        self.reason_codes = error.reason_codes


class SecretUnredacted(SnapshotRejected):
    def __init__(self, *args, **kwargs):
        error = __getattr__("SecretUnredacted")(*args, **kwargs)
        super().__init__(error.reasons, error.category)
        self.reason_codes = error.reason_codes
