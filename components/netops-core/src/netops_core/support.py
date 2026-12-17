"""Collect connection-level firmware warnings for a single tool result."""

from contextlib import contextmanager
from contextvars import Context, ContextVar
from functools import wraps
from inspect import iscoroutinefunction
from threading import Lock

from . import tested
from .identity import DeviceIdentity, PlatformMaps


DOCS = "docs/verified-support.md"
_OBSERVATIONS = ContextVar("firmware_observations", default=None)


def collecting() -> bool:
    return _OBSERVATIONS.get() is not None


class _Observations:
    def __init__(self):
        self.lock = Lock()
        self.targets = {}
        self.identities = {}
        self.models = {}
        self.model_platforms = {}

    def record(self, target, result, identity):
        with self.lock:
            previous = self.targets.get(target)
            if previous is None or previous["status"] == tested.UNKNOWN or result["status"] == tested.UNTESTED:
                self.targets[target] = result
                self.identities[target] = identity

    def identity(self, target):
        with self.lock:
            result = self.targets.get(target)
            if result is None:
                return None
            model = result["model"]
            if model is None and self.model_platforms.get(target) == result["platform"]:
                model = self.models.get(target)
            return self.identities[target](result, model)

    def record_model(self, target, platform, model):
        with self.lock:
            self.models[target] = model
            self.model_platforms[target] = platform

    def model(self, target):
        with self.lock:
            observed = self.targets.get(target)
            return (observed or {}).get("model") or self.models.get(target)

    def version(self, target):
        with self.lock:
            return (self.targets.get(target) or {}).get("device_version")

    def settled(self, target, observed):
        """Recheck a model-specific build after a separate read identified the model."""
        model = self.models.get(target)
        if (observed["status"] == tested.UNTESTED and observed["model"] is None and model is not None
                and observed["platform"] == self.model_platforms.get(target)):
            return tested.device_firmware(observed["platform"], observed["device_version"], model) or observed
        return observed

    def append(self, result):
        if not isinstance(result, dict):
            return result
        with self.lock:
            settled = ((target, self.settled(target, observed)) for target, observed in self.targets.items())
            warnings = [_warning(target, observed, self.models.get(target))
                        for target, observed in settled if observed["status"] != tested.TESTED]
        return {**result, "warnings": [*result.get("warnings", ()), *warnings]} if warnings else result


def _warning(target, result, model=None):
    status = result["status"]
    platform, version = result["platform"], result["device_version"]
    if status == tested.UNKNOWN:
        message = f"Firmware version could not be read for {target}. See {DOCS}."
    else:
        message = f"Untested firmware on {target} ({platform} {version}). See {DOCS}."
    return {
        "code": tested.WARNING_CODES[status], "target": target, "platform": platform,
        "model": result["model"] or model, "device_version": version, "verified_versions": result["tested_versions"],
        "message": message, "docs": DOCS,
    }


@contextmanager
def _bound(observations):
    token = _OBSERVATIONS.set(observations)
    try:
        yield
    finally:
        _OBSERVATIONS.reset(token)


def firmware_context():
    """Create a worker context that shares only the current firmware observations."""
    context = Context()
    context.run(_OBSERVATIONS.set, _OBSERVATIONS.get())
    return context


@contextmanager
def firmware_result():
    """Yield the function that adds observations when this scope owns the result."""
    if _OBSERVATIONS.get() is not None:
        yield lambda result: result
    else:
        with _bound(observations := _Observations()):
            yield observations.append


def with_firmware_warnings(function):
    """Attach warnings outside the operation payload, once at the outermost result boundary."""
    if iscoroutinefunction(function):
        @wraps(function)
        async def wrapped(*args, **kwargs):
            with firmware_result() as finish:
                return finish(await function(*args, **kwargs))
    else:
        @wraps(function)
        def wrapped(*args, **kwargs):
            with firmware_result() as finish:
                return finish(function(*args, **kwargs))
    return wrapped


def device_firmware(maps: PlatformMaps, profile, version=None, model=None):
    """Use only the registered inventory OS and its hand-maintained firmware list."""
    return tested.device_firmware(maps.catalog_platform(profile), version, model)


def observe(maps: PlatformMaps, target, profile, version=None, model=None, *, identity):
    """Adapters supply a function converting the selected result and model into a device identity."""
    if target and _OBSERVATIONS.get() is not None:
        observe_tested(target, device_firmware(maps, profile, version, model), identity=identity)


def observe_model(target, platform, model):
    if target and model is not None and (observations := _OBSERVATIONS.get()) is not None:
        observations.record_model(target, platform, model)


def observed_model(target):
    """The model observed for target in the current result scope (an identity or a model-only read), or None."""
    observations = _OBSERVATIONS.get()
    return observations.model(target) if observations is not None and target else None


def observed_version(target):
    """The firmware version observed for target in the current result scope (an identity read), or None."""
    observations = _OBSERVATIONS.get()
    return observations.version(target) if observations is not None and target else None


def observed_identity(target) -> DeviceIdentity | None:
    """Snapshot of this result's selected observation. A session must use its own verified reads."""
    observations = _OBSERVATIONS.get()
    return observations.identity(target) if observations is not None and target else None


def observe_tested(target, result, *, identity):
    """Also accept function-specific tested lists for managed targets."""
    if target and (observations := _OBSERVATIONS.get()) is not None and isinstance(result, dict):
        observations.record(target, result, identity)
