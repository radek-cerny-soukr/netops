"""Patch the FortiOS REST transport used by Helper reads."""
from functools import wraps

from netops_core.plugins.ft.read import wifi_rest as plugin

RestError = plugin.RestError


def patch_get(monkeypatch, fake):
    """`fake(target, path, **options)` replaces the GET of the FortiOS monitor (the plugin passes its services first)."""
    @wraps(fake)
    def through_plugin(services, path, **options):
        return fake(services.auth, path, **options)
    monkeypatch.setattr(plugin, "get", through_plugin)


def patch_transport(monkeypatch, name, value):
    """A module value of the transport (`TIMEOUT`, `_resolve_addresses`)."""
    monkeypatch.setattr(plugin, name, value)


def clear_rates():
    plugin.rest_rate.rates.clear()
