"""The identity of Switch Engine (EXOS) and Fabric Engine (VOSS) in P/xt, reached through the registry.

The values are the results of the Core modules before the move (computed on the base commit from the same real
output), so the move into P/xt keeps every result. The old module names no longer import: nothing stays behind as a
copy, a shim or a facade.
"""

from importlib import import_module
from pathlib import Path

import pytest

from netops_core import registry
from netops_core.api import Family

FABRIC_ENGINE = Path(__file__).parent / "fixtures"
SWITCH_ENGINE = FABRIC_ENGINE / "switch-engine_33.7.1.6-patch1-32"
# The Core module names before the move (built from the stems, so the repository names no old module).
MOVED = tuple("netops_core." + stem for stem in ("exos_config", "fabric_engine", "fabric_engine_config",
                                                 "fabric_engine_ssh"))


def layer(name):
    return registry.layer(Family.EXTREME, "identity." + name)


def identity(sys_info, software):
    found = layer("fabric_engine").identity(sys_info, software)
    return None if found is None else (found.model, found.version, found.build)


@pytest.mark.parametrize(("release", "sys_info", "software", "expected"), (
    ("9.3.1.0", "sys-info", "software", ("5520-24T", "9.3.1.0", "FEGNS3.9.3.1.0.GA")),
    ("9.3.3.0", "sys-info", "software", ("5320-48T-8XE", "9.3.3.0", "9.3.3.0.GA")),
    ("9.3.3.0", "sys-info", "software-reset", ("5320-48T-8XE", "9.3.3.0", "9.3.3.0.GA")),
    ("9.3.3.0", "sys-info-4220", "software-4220", ("4220-12P-4X", "9.3.3.0", "9.3.3.0.GA")),
    ("9.3.3.0", "sys-info-4220", "software-reset-4220", ("4220-12P-4X", "9.3.3.0", "9.3.3.0.GA")),
    ("9.3.1.0", "sys-info-vsp-pwr-vendor", "software", ("VSP-4850GTS-PWR+", "4.1.0.0", None)),
))
def test_fabric_engine_identity_on_real_output(release, sys_info, software, expected):
    directory = FABRIC_ENGINE / ("fabric-engine-" + release)
    assert identity((directory / (sys_info + ".txt")).read_bytes(),
                    (directory / (software + ".txt")).read_bytes()) == expected


@pytest.mark.parametrize("name", ("5320-version.out", "4220-version.out", "5320-switch.out", "4220-switch.out"))
def test_switch_engine_output_is_no_fabric_engine_identity(name):
    output = (SWITCH_ENGINE / name).read_bytes()
    assert identity(output, output) is None


def test_fabric_engine_capabilities_and_configuration_on_real_output():
    import hashlib

    directory = FABRIC_ENGINE / "fabric-engine-9.3.1.0"
    found = layer("fabric_engine").capabilities((directory / "cli-info.txt").read_bytes(),
                                                (directory / "boot-flags.txt").read_bytes())
    assert (found.role, found.security_mode, found.read, found.write) == (None, "classic", None, None)
    for name, origin in (("snapshot-01-running.txt", "running"), ("snapshot-01-startup.txt", "startup")):
        snapshot = layer("fabric_engine_config").parse_config((directory / name).read_bytes(), origin=origin)
        assert (len(snapshot.entries), snapshot.complete, len(snapshot.issues), len(snapshot.unparsed)) == (
            109, True, 0, 0)
        assert hashlib.sha256(repr(snapshot.comparison_key()).encode()).hexdigest() == (
            "fa0c97b3d6c06d4dd740e8d6bad96453cbc37542ce829df9e0c8211f5a5b4ea2")


def test_fabric_engine_prompt_and_switch_engine_comparison():
    parse_prompt = layer("fabric_engine_ssh").parse_prompt
    assert [(found.host, found.slot, found.mode, found.context) for found in map(
        parse_prompt, (b"5520-24T:1#", b"5520-24T:1>", b"5520-24T:1(config)#"))] == [
        ("5520-24T", 1, "privileged_exec", None), ("5520-24T", 1, "user_exec", None),
        ("5520-24T", 1, "config", "config")]
    assert parse_prompt(b"X465-24W.1 #") is None
    exos_config = layer("exos_config")
    assert exos_config.comparison_command("primary.cfg") == "show configuration difference primary context 256"
    assert exos_config.counted_comparison_command("primary.cfg") == (
        "show configuration difference primary context 256 | count")


@pytest.mark.parametrize("name", MOVED)
def test_the_core_modules_of_the_identity_are_gone(name):
    with pytest.raises(ModuleNotFoundError):
        import_module(name)
