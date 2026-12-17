"""Compatibility exports for Admin callers of the registered Fortinet adapter."""
from netops_admin import plugin_host

__getattr__ = plugin_host.shim("schema_policy", "fortios")


class Policy(__getattr__("Policy")):
    def __init__(self, library, document, digest):
        with plugin_host.converting():
            super().__init__(library, document, digest)

    def require(self, path, scope, operation, changes, state, references=None, snapshot_sha256=None):
        with plugin_host.converting():
            return super().require(path, scope, operation, changes, state, references, snapshot_sha256)


def load(library, path, expected_sha256):
    policy = __getattr__("load")(library, path, expected_sha256)
    return plugin_host.ConvertingObject(policy, plugin_host.to_role)
