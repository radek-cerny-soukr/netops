"""Tested versions: one rule for "tested" and "untested" firmware.

NetOps does not refuse an OS version, build or model only because a function was not tested on it. Each function
keeps the list of the versions it was tested on where it is today (Admin profiles, Helper and Auditor modules);
this module compares the device against that list in one way and returns the same structure everywhere:

    {"status": "tested" | "untested" | "unknown", "platform":..., "device_version":..., "model":...,
     "tested_versions": [...], "message":...}

- tested: the version of the device is exactly one of the listed versions (plain string comparison, no ranges and
  no families), and when the list names a model, the model of the device is the listed one;
- untested: the version (or the model) of the device is not listed; the function runs as on a tested one;
- unknown: the version of the device could not be read; the caller keeps its technical refusal, since without a
  version it cannot plan reliably.

No function adds a warning or a qualifying message for an untested status: message
is None for a tested and an untested version, and only an unknown version keeps the technical message that the
version could not be read. Connection results separately report firmware warnings using VERIFIED_FIRMWARE.
Operation qualification is described in the documentation. Plans stored by an earlier
release may still hold a message for an untested version; valid() reads them back.
"""
from __future__ import annotations

# Release tooling reads VERIFIED_FIRMWARE with runpy outside the package.
if __package__:
    from .api import PluginV1, TestedIdentity

TESTED = "tested"
UNTESTED = "untested"
UNKNOWN = "unknown"
STATUSES = (TESTED, UNTESTED, UNKNOWN)
UNKNOWN_MESSAGE = "the %s version of the device could not be read; tested versions: %s."

# Plugin registration and standalone file traversal have different orders.
_RELEASE_TAIL = ("cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos", "juniper_junos", "juniper_junos_els",
                 "ruckus_unleashed", "ruckus_zoneflex")


def _release_order(declared: dict) -> dict:
    """Keep connection evidence in the order used by firmware warnings."""
    first = {os: builds for os, builds in declared.items() if os not in _RELEASE_TAIL}
    return {**first, **{os: declared[os] for os in _RELEASE_TAIL if os in declared}}


def _connection_firmware(rows) -> dict:
    """Connection evidence (rows without a function) per OS in declaration order: a build or a (model, build)."""
    firmware: dict = {}
    for row in rows:
        if row.function is None:
            firmware[row.os] = (*firmware.get(row.os, ()), row.build if row.model is None else (row.model, row.build))
    return firmware


def _declared() -> tuple:
    """The tested identities of the native plugins of the fixed list (podpora-api, read through the registry)."""
    from .registry import tested_identities

    return tested_identities()


# VERIFIED_FIRMWARE: the connection evidence of every OS in release order (_release_order).
if __package__:
    def __getattr__(name: str):
        if name == "VERIFIED_FIRMWARE":
            return _verified()
        # Existing model-specific readers use the same connection rows as the registry.
        if name == "FABRIC_ENGINE_CORE_BUILDS":
            return _model_builds("fabric_engine")
        if name == "SWITCH_ENGINE_CORE_BUILDS":
            return _model_builds("exos")
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
else:
    # Release tooling runs this file with runpy outside the package: it reads the plugin declarations as data.
    import ast as _ast
    import runpy as _runpy
    from pathlib import Path as _Path

    _connections: dict = {}
    for _path in sorted(_Path(__file__).with_name("plugins").glob("*/identity/tested_builds.py")):
        _rows = _runpy.run_path(str(_path))["CONNECTION"]
        if _path.parent.parent.name == "cs":
            # Cisco stores a (model, build) pair even when no model is required.
            _rows = {os: tuple(build if model is None else (model, build) for model, build in entries)
                     for os, entries in _rows.items()}
        _connections.update(_rows)
    for _path in sorted(_Path(__file__).with_name("plugins").glob("*/identity/ksys.py")):
        if _path.with_name("tested_builds.py").is_file():
            continue
        _tree = _ast.parse(_path.read_bytes(), str(_path))
        [_connection] = [node.value for node in _tree.body if isinstance(node, _ast.Assign)
                         and any(isinstance(t, _ast.Name) and t.id == "CONNECTION" for t in node.targets)]
        _connections.update(_ast.literal_eval(_connection))
    VERIFIED_FIRMWARE = _release_order(_connections)


def _model_builds(os: str) -> tuple:
    return tuple((row.model, row.build) for row in identities(os) if row.model is not None)


def _verified() -> dict:
    """One dict per process, built on first use (callers and tests may change it in place)."""
    found = globals().get("VERIFIED_FIRMWARE")
    if found is None:
        found = globals()["VERIFIED_FIRMWARE"] = _release_order(_connection_firmware(_declared()))
    return found


WARNING_CODES = {UNTESTED: "firmware_untested", UNKNOWN: "firmware_version_unknown"}


def device_firmware(platform: str, version: str | None, model: str | None = None) -> dict | None:
    """Compare a live identity with the verified firmware for its Core platform.

    The EOS, Fabric Engine and ZoneFlex evidence identifies specific model and image pairs, and so does the
    Switch Engine evidence of universal hardware (5320, 4220); the other ExtremeXOS builds are keyed by the build.
    The IOS, IOS XE and NX-OS evidence is keyed by the software release, so a
    model printed by those devices is descriptive only.
    """
    return identity_support(platform, version, model)


def _entry(item):
    """A tested entry is a version string or a (model, version) pair."""
    if isinstance(item, str) and item:
        return None, item
    if (isinstance(item, (tuple, list)) and len(item) == 2
            and all(isinstance(part, str) and part for part in item)):
        return item[0], item[1]
    raise ValueError("a tested version is a non-empty string or a (model, version) pair")


def _identities(os, entries, function):
    for entry in entries:
        model, build = _entry(entry)
        yield TestedIdentity(os, build, model, function)


def identities(os: str, function: str | None = None, *, plugin: PluginV1 | None = None) -> tuple[TestedIdentity, ...]:
    """Return one exact scope in declaration order. Pass the caller's role-local plugin if available.

    Without a plugin, a named function reads the declarations of the native plugins of the fixed list (registry).
    Plugins without declarations use Core connection evidence.
    A named function never inherits connection evidence.
    """
    if plugin is not None and plugin.identities:
        return tuple(row for row in plugin.identities if row.os == os and row.function == function)
    if function is not None:
        return tuple(row for row in _declared() if row.os == os and row.function == function)
    return tuple(_identities(os, _verified().get(os, ()), None))


def identity_support(os: str, build: str | None, model: str | None = None, function: str | None = None,
                     *, plugin: PluginV1 | None = None) -> dict | None:
    """Return None when the scope has no evidence, otherwise compare the exact device identity."""
    entries = identities(os, function, plugin=plugin)
    return _compare(os, build, model, entries) if entries else None


def support(platform: str, device_version, tested, *, model=None, function: str = "this function") -> dict:
    """Compare the device with the tested versions of one function.

    platform names the OS (for example "FortiOS" or "fortios"), device_version is the version or build as the
    function reads it, tested lists version strings or (model, version) pairs, model is the device model when the
    list names models. A model is compared only for the entries that name one. function is kept for the callers;
    no message names it.
    """
    entries = tuple(_identities(platform, tested, None))
    if not entries:
        raise ValueError("a function needs at least one tested version")
    return _compare(platform, device_version, model, entries)


def _compare(platform, device_version, model, entries: tuple[TestedIdentity, ...]) -> dict:
    shown = [row.build if row.model is None else f"{row.model} {row.build}" for row in entries]
    if not isinstance(device_version, str) or not device_version:
        return {"status": UNKNOWN, "platform": platform, "device_version": None, "model": model,
                "tested_versions": shown, "message": UNKNOWN_MESSAGE % (platform, ", ".join(shown))}
    matched = any(row.build == device_version and (row.model is None or row.model == model) for row in entries)
    return {"status": TESTED if matched else UNTESTED, "platform": platform, "device_version": device_version,
            "model": model, "tested_versions": shown, "message": None}


def is_tested(result) -> bool:
    return isinstance(result, dict) and result.get("status") == TESTED


def valid(result) -> bool:
    """A firmware_support structure as this module writes it (used to read stored plans back)."""
    if not isinstance(result, dict):
        return False
    if set(result) != {"status", "platform", "device_version", "model", "tested_versions", "message"}:
        return False
    texts = (result["platform"],)
    optional = (result["device_version"], result["model"], result["message"])
    return (result["status"] in STATUSES and all(isinstance(item, str) for item in texts)
            and all(item is None or isinstance(item, str) for item in optional)
            and isinstance(result["tested_versions"], list)
            and all(isinstance(item, str) for item in result["tested_versions"])
            and (result["message"] is None or result["status"] != TESTED))
