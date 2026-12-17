"""Admin's scoped audit entry point, with the same rule engine as the Auditor."""
from .plugin_host import plugin_call


def views(library, tree):
    return plugin_call("scoped_fortios.views", "fortios", dict(library=library, tree=tree))


def run(library, tree, tenant, device, policy=None):
    return plugin_call("scoped_fortios.run", "fortios",
                       dict(library=library, tree=tree, tenant=tenant, device=device, policy=policy))
