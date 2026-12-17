"""The engine reads the FortiOS REST monitor through the plugin's transport (`netops_core.plugins.ft.read.wifi_rest`);
the network overview translates plugin exceptions into Helper exceptions. A test that replaces the transport of an engine read
patches both, so that it holds for either route; a test of the Helper transport itself keeps `netops_helper.wifi_rest`.
"""
from functools import wraps

from netops_core.plugins.ft.read import wifi_rest as plugin
from netops_helper import wifi_rest as helper

RestError = plugin.RestError


def patch_get(monkeypatch, fake):
    """`fake(target, path, **options)` replaces the GET of the FortiOS monitor (the plugin passes its services first)."""
    @wraps(fake)
    def through_plugin(services, path, **options):
        return fake(services.auth, path, **options)
    monkeypatch.setattr(helper, "get", fake)
    monkeypatch.setattr(plugin, "get", through_plugin)


def patch_transport(monkeypatch, name, value):
    """A module value of the transport (`TIMEOUT`, `_resolve_addresses`) on both routes."""
    monkeypatch.setattr(helper, name, value)
    monkeypatch.setattr(plugin, name, value)


def clear_rates():
    helper.rest_rate.rates.clear()
