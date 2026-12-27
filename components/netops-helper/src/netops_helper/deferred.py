"""Publish complete Helper declarations on first use, including concurrent first calls."""

from functools import wraps
from threading import RLock
from types import ModuleType


def once(build):
    """Like a zero-argument cache, but only one thread runs the factory at a time."""
    lock = RLock()
    missing = value = object()

    @wraps(build)
    def get():
        nonlocal value
        if value is missing:
            with lock:
                if value is missing:
                    value = build()
        return value

    return get


def attributes(module, **loaders):
    """Expose declarations by their original names without loading a layer on import."""
    def resolve(name):
        if name not in loaders:
            raise AttributeError(f"module {module!r} has no attribute {name!r}")
        return loaders[name]()

    return resolve


_PENDING = object()
_PUBLICATION = RLock()


class _DeclaredModule(ModuleType):
    """Keep lazy exports enumerable in the module dictionary, including before first access."""

    def __getattribute__(self, name):
        value = super().__getattribute__(name)
        if value is _PENDING:
            # Load outside the publication lock: the factory may import another module.
            loaded = self.__getattr__(name)
            with _PUBLICATION:
                value = super().__getattribute__(name)
                if value is _PENDING:
                    setattr(self, name, loaded)
                    value = loaded
        return value


def declare(module, names):
    """Resolve declared names through the same module __getattr__ as other lazy exports."""
    module.__class__ = _DeclaredModule
    vars(module).update(dict.fromkeys(names, _PENDING))
