"""Collect connection-level firmware warnings for a single tool result."""

from contextlib import contextmanager
from contextvars import Context, ContextVar
from functools import wraps
from inspect import iscoroutinefunction
import re
from threading import Lock

from . import cisco_identity, fabric_engine, fortios, nxos_config, platforms, prompt, tested


DOCS = "docs/verified-support.md"
_OBSERVATIONS = ContextVar("firmware_observations", default=None)
# Admin's profile names differ from the Core inventory names.
_PROFILE_NAMES = {
    "ios": "cisco_ios", "iosxe": "cisco_xe", "nxos": "cisco_nxos", "eos": "arista_eos",
    "junos": "juniper_junos", "ruckus": "ruckus_unleashed",
}
_VERSION_TOKEN = r"[0-9][A-Za-z0-9_.()+:-]{0,95}"
_VERSION = "(" + _VERSION_TOKEN + ")"
_MODEL = r"([A-Za-z0-9][A-Za-z0-9_.()+:-]{0,95})"
_VERSION_RECORDS = {
    "arista_eos": r"^Software image version:[ \t]+" + _VERSION + r"(?:[ \t]+\(engineering build\))?[ \t]*$",
    "exos": (r"^[ \t]*Image[ \t]*:[ \t]*(?:ExtremeXOS|Extreme Networks Switch Engine) version[ \t]+"
             r"([0-9]+(?:\.[0-9]+){3})(?:[ \t]+\1-(patch[0-9]+-[0-9]+))?[ \t]+by\b"),
    "juniper_junos": r"^Junos:[ \t]+" + _VERSION + r"[ \t]*$",
    "juniper_junos_els": r"^Junos:[ \t]+" + _VERSION + r"[ \t]*$",
    "ruckus_unleashed": r"^[ \t]*Version[ \t]*=[ \t]+(" + _VERSION_TOKEN + r"[ \t]+build[ \t]+[0-9]{1,8})[ \t]*$",
}
_MODEL_RECORDS = {
    "cisco_ios": r"^cisco[ \t]+" + _MODEL + r"[ \t]+\(",
    "cisco_xe": r"^cisco[ \t]+" + _MODEL + r"[ \t]+\(",
    "arista_eos": r"^Arista[ \t]+" + _MODEL + r"(?:[ \t].*)?$",
    "exos": r"^[ \t]*(?:System Type|Platform|Switch Model)[ \t]*:[ \t]*" + _MODEL + r"[ \t]*$",
    "juniper_junos": r"^Model:[ \t]*" + _MODEL + r"[ \t]*$",
    "juniper_junos_els": r"^Model:[ \t]*" + _MODEL + r"[ \t]*$",
    "ruckus_unleashed": r"^[ \t]*Model[ \t]*=[ \t]*" + _MODEL + r"[ \t]*$",
}
_IDENTITY_COMMANDS = {
    "fortios": {"get system status"}, "fortiadc": {"get system status"},
    "ruckus_unleashed": {"show sysinfo"}, "exos": {"show version"},
    "cisco_ios": {"show version"}, "cisco_xe": {"show version"},
    "cisco_nxos": {"show version"}, "arista_eos": {"show version"},
    "juniper_junos": {"show version", "show version | no-more"},
    "juniper_junos_els": {"show version", "show version | no-more"},
}
# Commands that name only the model: EXOS show version has no model line, show switch (read by every role) names it
# in System Type. The model completes a version observation of the same result; it never makes a warning by itself.
_MODEL_COMMANDS = {"exos": {"show switch"}}


class _Observations:
    def __init__(self):
        self.lock = Lock()
        self.targets = {}
        self.models = {}

    def record(self, target, result):
        with self.lock:
            previous = self.targets.get(target)
            if previous is None or previous["status"] == tested.UNKNOWN or result["status"] == tested.UNTESTED:
                self.targets[target] = result

    def record_model(self, target, model):
        with self.lock:
            self.models[target] = model

    def model(self, target):
        with self.lock:
            observed = self.targets.get(target)
            return (observed or {}).get("model") or self.models.get(target)

    def version(self, target):
        with self.lock:
            return (self.targets.get(target) or {}).get("device_version")

    def settled(self, target, observed):
        """The observation compared again with the model that a model-only read (show switch) named afterwards:
        a Switch Engine build is tested on named models only, and show version names none."""
        model = self.models.get(target)
        if (observed["status"] == tested.UNTESTED and observed["model"] is None and model is not None
                and observed["platform"] in _MODEL_COMMANDS):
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


def catalog_platform(profile):
    """The Core inventory platform for an inventory or Admin profile name, when known."""
    if not isinstance(profile, str):
        return None
    try:
        return platforms.normalize(_PROFILE_NAMES.get(profile, profile))
    except platforms.PlatformError:
        return None


def observe(target, platform, version=None, model=None):
    """Record the result of reading firmware identity."""
    if target and (observations := _OBSERVATIONS.get()) is not None:
        result = tested.device_firmware(catalog_platform(platform), version, model)
        if result is not None:
            observations.record(target, result)


def observed_model(target):
    """The model observed for target in the current result scope (an identity or a model-only read), or None."""
    observations = _OBSERVATIONS.get()
    return observations.model(target) if observations is not None and target else None


def observed_version(target):
    """The firmware version observed for target in the current result scope (an identity read), or None."""
    observations = _OBSERVATIONS.get()
    return observations.version(target) if observations is not None and target else None


def observe_tested(target, result):
    """Record a result of tested.support() for a target whose tested list its function keeps itself.

    Managed FortiSwitch units are no independent Core targets (VERIFIED_FIRMWARE); the Auditor compares
    their builds with its own tested list and reports the result through the same warnings."""
    if target and (observations := _OBSERVATIONS.get()) is not None and isinstance(result, dict):
        observations.record(target, result)


def _one(pattern, text):
    if pattern:
        values = set(re.findall(pattern, text, re.MULTILINE | re.IGNORECASE))
        if len(values) == 1:
            return values.pop()
    return None


def observe_cli(target, profile, command, status, output):
    """Use a response from the existing transport. Only identity commands supply a version."""
    if _OBSERVATIONS.get() is None or not target or status == 255:
        return
    platform = catalog_platform(profile)
    if platform in _MODEL_COMMANDS and command in _MODEL_COMMANDS[platform]:
        if status in (0, None):
            if isinstance(output, bytes):
                output = output.decode("utf-8", "replace")
            model = _one(_MODEL_RECORDS[platform], output.replace("\r", ""))
            if model is not None:
                _OBSERVATIONS.get().record_model(target, model)
        return
    if platform not in tested.VERIFIED_FIRMWARE or command not in _IDENTITY_COMMANDS.get(platform, ()):
        return
    version = model = None
    if status in (0, None):
        if isinstance(output, bytes):
            output = output.decode("utf-8", "replace")
        output = output.replace("\r", "")
        if platform in platforms.PRODUCT_HARDWARE:
            if platform == "fortiadc":
                output = prompt.cleaned(output, prompt.PLATFORM_FORTIADC)
                output = re.sub(r"(?m)^Version:[ \t]+n/a[ \t]*$", "", output)
            try:
                hardware, release, build = platforms.version_record(output)
            except platforms.VersionRecordError:
                pass
            else:
                if hardware.startswith(platforms.PRODUCT_HARDWARE[platform]):
                    model, version = hardware, f"{release} build{build}"
        elif platform == "cisco_nxos":
            try:
                model, version = nxos_config.version_identity(output, require_model=False)
            except ValueError:
                pass
        elif platform in {"cisco_ios", "cisco_xe"}:
            version = cisco_identity.release(output, xe=platform == "cisco_xe")
            model = _one(_MODEL_RECORDS[platform], output)
        else:
            version = _one(_VERSION_RECORDS.get(platform), output)
            if platform.startswith("juniper_junos") and version is None:
                version = _one(r"^JUNOS (?:Software Release|Base OS boot)[ \t]+\[" + _VERSION + r"\]", output)
            if platform == "exos" and version is not None:
                version = "-".join(part for part in version if part)
            if platform == "ruckus_unleashed" and version is not None:
                version = " ".join(version.split())
            model = _one(_MODEL_RECORDS.get(platform), output)
    observe(target, platform, version, model)


def observe_fortios_config(target, text):
    """Use the firmware header of an existing FortiOS configuration read."""
    for line in text.lstrip("\ufeff").splitlines():
        header = line.strip()
        if not header.startswith("#config-version="):
            continue
        match = fortios.CONFIG_HEADER.match(header)
        if match is None:
            observe(target, "fortios")
        else:
            model, release, build = match.group("model", "version", "build")
            observe(target, "fortios", f"{release} build{build}", model)
        return


def observe_fortios_api(target, document):
    """Use only the firmware fields of an existing FortiOS REST response."""
    if not isinstance(document, dict) or not ({"version", "build"} & document.keys()):
        return
    version, build = document.get("version"), document.get("build")
    if type(build) is int and 0 <= build <= 999999:
        build = f"{build:04d}"
    if (isinstance(version, str) and re.fullmatch(r"v?[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}", version)
            and isinstance(build, str) and re.fullmatch(r"[0-9]{4,6}", build)):
        observe(target, "fortios", f"{version.removeprefix('v')} build{build}")
    else:
        observe(target, "fortios")


def observe_fabric_engine(target, identity: fabric_engine.Identity | None):
    # Call after reading SOFTWARE, which can establish the image build.
    observe(target, fabric_engine.PLATFORM, identity.build if identity else None,
            identity.model if identity else None)
