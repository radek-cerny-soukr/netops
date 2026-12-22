"""Late loading of the approved network overview adapters."""

from functools import partial
from importlib import import_module
from types import MappingProxyType, SimpleNamespace

ADAPTERS = MappingProxyType({
    "fortinet": "fortinet", "exos": "exos", "fabric_engine": "fabric_engine",
    "cisco_ios": "cisco", "cisco_xe": "cisco", "cisco_nxos": "cisco",
    "arista_eos": "eos", "juniper_junos": "junos", "juniper_junos_els": "junos",
    "fortiadc": "fortiadc", "ruckus_unleashed": "ruckus", "linux": "linux",
})

_LOADERS = {
    "fortinet": lambda: import_module(".fortinet", __package__),
    "exos": lambda: _extreme("read.overview.overview_exos"),
    "fabric_engine": lambda: _xt_layer("read.overview.overview_fabric_engine"),
    "cisco": lambda: import_module(".cisco", __package__),
    "eos": lambda: import_module(".eos", __package__),
    "junos": lambda: import_module(".junos", __package__),
    "fortiadc": lambda: import_module(".fortiadc", __package__),
    "ruckus": lambda: import_module(".ruckus", __package__),
    "linux": lambda: import_module(".linux", __package__),
}


def _xt_layer(name):
    """An overview adapter of the Extreme plugin (P/xt read layer) through the registry."""
    from .. import plugin_host

    return plugin_host.xt_layer(name)


def _tables():
    # The table parsers load only when a port or PoE capture is parsed, as before the move.
    from .. import tables

    return tables


def _extreme(name):
    """The overview adapter of the Extreme plugin (P/xt read layer) with the Helper's parsers bound to `assemble`.

    The plugin never imports the role: the role passes its own modules at call time.
    """
    from .. import normalization, optics, triage_health

    module = _xt_layer(name)
    return SimpleNamespace(plan=module.plan, assemble=partial(
        module.assemble, normalization=normalization, triage_health=triage_health, optics=optics,
        load_tables=_tables))


def adapter(platform):
    module = ADAPTERS.get(platform)
    if module is None:
        return None
    name = f"{__name__}.{module}"
    try:
        return _LOADERS[module]()
    except ModuleNotFoundError as error:
        if error.name != name:
            raise
        return None
