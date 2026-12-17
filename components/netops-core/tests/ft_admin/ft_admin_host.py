"""Fresh copies keep overrides local to the operation under test."""
from types import SimpleNamespace

from netops_admin import plugin_host
from netops_core.host import operation_context


def configuration_service():
    return plugin_host.host().configuration


def admin_host(operation):
    host = SimpleNamespace(**{key: SimpleNamespace(**vars(group))
                              for key, group in vars(plugin_host.host()).items()})
    return operation_context(operation, host).host
