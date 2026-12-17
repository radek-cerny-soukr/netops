"""Shared exports still used by Admin schema plans."""
from .plugin_host import capability, plugin_call

SECRET_ATTRIBUTE = capability("schema_checks.SECRET_ATTRIBUTE", "fortios")


def references(library, tree, complete=True):
    return plugin_call("schema_checks.references", "fortios", dict(library=library, tree=tree, complete=complete))


def upgrade(current, target, tree):
    return plugin_call("schema_checks.upgrade", "fortios", dict(current=current, target=target, tree=tree))
