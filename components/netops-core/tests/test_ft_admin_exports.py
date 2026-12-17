"""All compatibility exports are selectable from a fresh native registry."""
from contextlib import nullcontext

from netops_core.api import PluginResources
from netops_core.domain import Operation, Role
from netops_core.registry import Registry


def test_admin_exports():
    view = Registry(Role.ADMIN)
    found = set()
    for op in view.operations:
        if op.name.startswith("admin."):
            with view.pin(op, nullcontext(PluginResources("test"))) as invoke:
                assert invoke(None).__name__.split(".")[-1] == op.name.removeprefix("admin.")
            found.add((op.os, op.name))
    for os, name in (("fortios", "fortios_tables"), ("fortiadc", "fortiadc_snmp")):
        assert (os, "admin." + name) in found
        assert view.select(Operation(Role.ADMIN, os, "execution")).handler


def test_admin_profile_sources_match_the_registered_documents():
    import json

    view = Registry(Role.ADMIN)
    for os in ("fortios", "fortiadc"):
        def fetch(name):
            op = Operation(Role.ADMIN, os, name)
            with view.pin(op, nullcontext(PluginResources("test"))) as invoke:
                return invoke(None)

        documents = fetch("profile_files")
        assert documents
        for filename, table, path in documents:
            assert filename == path.name and filename.startswith(os + "-")
            assert json.loads(path.read_bytes()) == fetch("profile:" + table)
        assert fetch("audit.engine").load_catalog(os)
