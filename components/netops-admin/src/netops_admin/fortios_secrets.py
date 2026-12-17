"""Compatibility exports for Admin callers of the registered Fortinet adapter."""
from netops_admin import plugin_host

__getattr__ = plugin_host.shim("fortios_secrets", "fortios")


class SecretBundle(plugin_host.exports("fortios_secrets").SecretBundle):
    def __init__(self, refs, values):
        with plugin_host.converting():
            super().__init__(refs, values, profiles=plugin_host.host().profiles)

    @classmethod
    def load(cls, access, refs):
        return plugin_host.plugin_call("secret_bundle.load", "fortios",
                                       dict(access=plugin_host.as_api(access), refs=refs))
