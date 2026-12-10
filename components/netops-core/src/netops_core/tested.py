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

No function adds a warning or a qualifying message for an untested status (decision of 2026-11-28, §54): message
is None for a tested and an untested version, and only an unknown version keeps the technical message that the
version could not be read. Connection results separately report firmware warnings using VERIFIED_FIRMWARE.
Operation qualification is described in the documentation. Plans stored by an earlier
release may still hold a message for an untested version; valid() reads them back.
"""
from __future__ import annotations

TESTED = "tested"
UNTESTED = "untested"
UNKNOWN = "unknown"
STATUSES = (TESTED, UNTESTED, UNKNOWN)
UNKNOWN_MESSAGE = "the %s version of the device could not be read; tested versions: %s."

# Exact virtual-image and hardware identities for the Core ACLI evidence. Downstream
# operations keep their own tested entries.
FABRIC_ENGINE_CORE_BUILDS = (("5520-24T", "FEGNS3.9.3.1.0.GA"), ("5320-48T-8XE", "9.3.3.0.GA"),
                             ("4220-12P-4X", "9.3.3.0.GA"))
RUCKUS_ZONEFLEX_CORE_BUILDS = (("7055", "104.0.0.0.1347"),)
# Universal hardware with the Switch Engine banner: the model as show switch prints it in System Type. show version
# names no model, so firmware_warnings compares the build again once show switch has named the model.
SWITCH_ENGINE_CORE_BUILDS = (("5320-48T-8XE-SwitchEngine", "33.7.1.6-patch1-32"),
                             ("4220-12P-4X-SwitchEngine", "33.7.1.6-patch1-32"))


# Exact firmware identities. ZoneFlex uses the qualified Core capture pending
# its live rows in release/support-evidence.json.
VERIFIED_FIRMWARE = {
    "fortios": ("7.6.8 build3744", "7.6.9 build3752", "8.0.2 build0251", "8.0.3 build0253"),
    "fortiadc": ("7.6.7 build0676",),
    "exos": ("33.6.1.14", "33.7.1.6", "33.7.1.6-patch1-11") + SWITCH_ENGINE_CORE_BUILDS,
    "fabric_engine": FABRIC_ENGINE_CORE_BUILDS,
    "cisco_ios": ("15.9(3)M12", "15.2(20200924:215240)"),
    "cisco_xe": ("17.18.2",),
    "cisco_nxos": ("9.3(12)",),
    "arista_eos": (("cEOSLab", "4.36.1F"), ("cEOSLab", "4.36.1F-48405728.4361F")),
    "juniper_junos": ("26.2R1.7",),
    "juniper_junos_els": ("26.2R1.7",),
    "ruckus_unleashed": ("200.15.6.212 build 27",),
    "ruckus_zoneflex": RUCKUS_ZONEFLEX_CORE_BUILDS,
}
WARNING_CODES = {UNTESTED: "firmware_untested", UNKNOWN: "firmware_version_unknown"}


def device_firmware(platform: str, version: str | None, model: str | None = None) -> dict | None:
    """Compare a live identity with the verified firmware for its Core platform.

    The EOS, Fabric Engine and ZoneFlex evidence identifies specific model and image pairs, and so does the
    Switch Engine evidence of universal hardware (5320, 4220); the other ExtremeXOS builds are keyed by the build.
    The IOS, IOS XE and NX-OS evidence is keyed by the software release, so a
    model printed by those devices is descriptive only.
    """
    entries = VERIFIED_FIRMWARE.get(platform)
    return support(platform, version, entries, model=model) if entries else None


def _entry(item):
    """A tested entry is a version string or a (model, version) pair."""
    if isinstance(item, str) and item:
        return None, item
    if (isinstance(item, (tuple, list)) and len(item) == 2
            and all(isinstance(part, str) and part for part in item)):
        return item[0], item[1]
    raise ValueError("a tested version is a non-empty string or a (model, version) pair")


def _shown(model, version) -> str:
    return version if model is None else "%s %s" % (model, version)


def support(platform: str, device_version, tested, *, model=None, function: str = "this function") -> dict:
    """Compare the device with the tested versions of one function.

    platform names the OS (for example "FortiOS" or "fortios"), device_version is the version or build as the
    function reads it, tested lists version strings or (model, version) pairs, model is the device model when the
    list names models. A model is compared only for the entries that name one. function is kept for the callers;
    no message names it.
    """
    entries = [_entry(item) for item in tested]
    if not entries:
        raise ValueError("a function needs at least one tested version")
    shown = [_shown(*item) for item in entries]
    if not isinstance(device_version, str) or not device_version:
        return {"status": UNKNOWN, "platform": platform, "device_version": None, "model": model,
                "tested_versions": shown, "message": UNKNOWN_MESSAGE % (platform, ", ".join(shown))}
    matched = any(version == device_version and (listed is None or listed == model)
                  for listed, version in entries)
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
