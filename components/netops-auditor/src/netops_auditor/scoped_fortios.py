"""Run the scoped catalog through the Auditor registry."""
from .plugin_host import plugin_call


def run(library, tree, tenant, device, policy=None):
    return plugin_call("scoped_fortios.run", "fortios",
                       dict(library=library, tree=tree, tenant=tenant, device=device, policy=policy))
