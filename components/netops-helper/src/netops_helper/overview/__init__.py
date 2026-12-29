"""Late loading of the approved network overview adapters."""

from functools import partial
from importlib import import_module
from types import MappingProxyType, SimpleNamespace

from netops_core.api import Family
from netops_core.platforms import MANIFEST
from netops_core.registry import layer

from .. import deferred


def _adapter(rules, key, services):
    try:
        module = rules._LOADERS[key]()
    except ModuleNotFoundError as error:
        if error.name != f"{rules.__package__}.overview.{key}":
            raise
        return None
    return SimpleNamespace(plan=module.plan, assemble=partial(module.assemble, **services(rules)))


def _port_errors():
    from .. import port_errors

    return port_errors


class _CiscoAdapter:
    @staticmethod
    @deferred.once
    def _reader():
        _, readers = layer(Family.CISCO, "read.hpage").overview___adapters()
        return readers["cisco"]

    @property
    def module_name(self):
        return self._reader().module_name

    def __call__(self):
        load = self._reader()
        module = load()
        from .. import normalization

        module.bind(normalization, _port_errors)
        return module


def _ar_services(_ar):
    from .. import normalization

    def tabular(profile, text):
        from .. import port_errors
        return port_errors.tabular(profile, text)

    def load_tables():
        from .. import tables
        parser = layer(Family.CISCO, "read.hpage").overview___ar_services__load_tables()
        return parser, tables.port, tables.STATUS_UP

    health = SimpleNamespace(_TOP_CPU=_ar._TOP_CPU, _TOP_MEM=_ar._TOP_MEM, eos_cpu=_ar.eos_cpu,
                             eos_environment=_ar.eos_environment)
    return dict(parse_identity=normalization.parse_identity, normalize_port=normalization.normalize_port,
                load_tables=load_tables, tabular=tabular, triage_health=health)


def _ju_services(_ju):
    from .. import normalization, optics, triage_port

    def interfaces(text):
        from .. import tables  # noqa: F401  (bind the table parsers before using them)
        return layer(Family.JUNIPER, "read.htab").junos_interfaces(text)

    def cluster_status(text):
        return layer(Family.JUNIPER, "read.htab").junos_cluster_status(text)

    identity = SimpleNamespace(parse_identity=normalization.parse_identity, IdentityError=normalization.IdentityError,
                               supplement_identity=normalization.supplement_identity)
    health = SimpleNamespace(Unparsed=_ju.Unparsed, _junos_routing_engine=_ju._junos_routing_engine,
                             _junos_environment=_ju._junos_environment)
    return dict(normalization=identity, triage_health=health, _number=optics._number,
                tables=SimpleNamespace(junos_interfaces=interfaces, junos_cluster_status=cluster_status),
                port_errors=SimpleNamespace(junos=triage_port._port_errors))


@deferred.once
def _adapters():
    """Build the platform map and its loaders together on first access."""
    _ar = layer(Family.ARISTA, "read.hdiag")
    _ju = layer(Family.JUNIPER, "read.hdiag")

    # Use inventory order without loading Cisco for every other platform.
    adapters = MappingProxyType({
        "fortinet": "fortinet", "exos": "exos", "fabric_engine": "fabric_engine",
        **{spec.helper: "cisco" for spec in MANIFEST.values() if spec.helper and spec.vendor == "cisco"},
        **_ar.ADAPTERS, **_ju.ADAPTERS,
        "fortiadc": "fortiadc", "ruckus_unleashed": "ruckus", "linux": "linux",
    })
    loaders = {
        "fortinet": lambda: import_module(".fortinet", __package__),
        "exos": lambda: _extreme("read.overview.overview_exos"),
        "fabric_engine": lambda: _xt_layer("read.overview.overview_fabric_engine"),
        "cisco": _CiscoAdapter(),
        **{key: partial(_adapter, _ar, key, _ar_services) for key in _ar._LOADERS},
        **{key: partial(_adapter, _ju, key, _ju_services) for key in _ju._LOADERS},
        "fortiadc": lambda: import_module(".fortiadc", __package__),
        "ruckus": lambda: _ru_layer("read.overview.overview_ruckus"),
        "linux": lambda: _linux("read.overview.overview_linux"),
    }
    return adapters, loaders


def __getattr__(name):
    if name == "ADAPTERS":
        return _adapters()[0]
    if name == "_LOADERS":
        return _adapters()[1]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _xt_layer(name):
    """An overview adapter of the Extreme plugin (P/xt read layer) through the registry."""
    from .. import plugin_host

    return plugin_host.xt_layer(name)


def _ru_layer(name):
    """An overview adapter of the Ruckus plugin (P/ru read layer) through the registry."""
    from .. import plugin_host

    return plugin_host.ru_layer(name)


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


def _linux(name):
    """The overview adapter of the Linux plugin (P/lx read layer) with the Helper's catalogue and parsers.

    The catalogue is taken when the adapter runs, so the plan follows the one that is active at that time. The adapter
    gets only the parsers it uses, not the whole Helper host, whose assembly loads the Fortinet plugin.
    """
    from .. import normalization, plugin_host, query_catalog

    module = plugin_host.lx_layer(name)
    return SimpleNamespace(plan=lambda scope: module.plan(scope, catalog=query_catalog.READ_QUERIES),
                           assemble=partial(module.assemble, normalization=normalization, load_tables=_tables),
                           NOT_APPLICABLE=module.NOT_APPLICABLE)


def adapter(platform):
    adapters, loaders = _adapters()
    module = adapters.get(platform)
    if module is None:
        return None
    name = getattr(loaders[module], "module_name", f"{__name__}.{module}")
    try:
        return loaders[module]()
    except ModuleNotFoundError as error:
        if error.name != name:
            raise
        return None
