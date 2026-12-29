"""The version answers of Fortinet, Extreme and Ruckus are read in their plugins; Core asks the registry for them."""

import ast
from pathlib import Path
import subprocess
import sys

import pytest

from netops_core import firmware_warnings as warnings, registry
from netops_core.api import Family
from netops_core.plugins.ar.identity import ksys as eos
from netops_core.plugins.cs.identity import ksys as cisco
from netops_core.plugins.ft.identity import firmware_fortinet
from netops_core.plugins.ju.identity import ksys as junos
from netops_core.plugins.ru.identity import firmware_ruckus
from netops_core.plugins.xt.identity import firmware_extreme

MOVED = {
    firmware_fortinet: {"observe_fortios_config", "observe_fortios_api"},
    firmware_extreme: {"_fabric_engine", "_MODEL_COMMANDS", "exos_version", "observe_fabric_engine"},
}
COMMANDS = {
    "fortios": (firmware_fortinet, {"get system status"}),
    "fortiadc": (firmware_fortinet, {"get system status"}),
    "exos": (firmware_extreme, {"show version"}),
    "fabric_engine": (firmware_extreme, set()),
    "ruckus_unleashed": (firmware_ruckus, {"show sysinfo"}),
}
STATUS = "Version: {}-VM64 v{},build{},release\nVersion: n/a\n"
UNLEASHED = "Model= R610\r\n Version=  200.15.6.212 \t build   27 \r\n"


def defined(module):
    names = set()
    for node in ast.parse(Path(module.__file__).read_text(encoding="utf-8")).body:
        if isinstance(node, ast.FunctionDef):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names.update(target.id for target in node.targets if isinstance(target, ast.Name))
    return names


@pytest.mark.parametrize("module", MOVED, ids=lambda module: module.__name__.rpartition(".")[2])
def test_the_plugin_defines_the_symbols_and_core_does_not(module):
    assert MOVED[module] <= defined(module)
    assert not MOVED[module] & defined(warnings)


@pytest.mark.parametrize("os", COMMANDS)
def test_the_plugin_declares_the_commands_and_core_does_not(os):
    module, commands = COMMANDS[os]
    row = registry.firmware_records(os)
    assert row is module.FIRMWARE_RECORDS[os] and set(row.commands) == commands
    for table in (cisco.FIRMWARE_RECORDS, cisco._MODEL_RECORDS, eos.FIRMWARE_RECORDS, junos.FIRMWARE_RECORDS):
        assert os not in table


def test_the_other_systems_keep_the_rows_of_core():
    moved = {**eos.FIRMWARE_RECORDS, **junos.FIRMWARE_RECORDS}
    assert set(cisco.FIRMWARE_RECORDS) | set(moved) == {
        "cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos", "juniper_junos", "juniper_junos_els"}
    assert not set(cisco.FIRMWARE_RECORDS) & set(moved)
    for os, row in cisco.FIRMWARE_RECORDS.items():
        assert registry.layer(Family.CISCO, "identity.ksys").FIRMWARE_RECORDS[os] is row
    for os, row in moved.items():
        assert registry.firmware_records(os) is row


def test_core_hands_out_no_moved_name():
    for name in ("exos_version", "observe_fabric_engine", "observe_fortios_api", "_fabric_engine", "_MODEL_COMMANDS",
                 "observe_fortios_config", "missing"):
        with pytest.raises(AttributeError, match=f"has no attribute '{name}'"):
            getattr(warnings, name)


@pytest.mark.parametrize(("os", "command", "output", "version", "model"), [
    ("fortios", "get system status", "Version: FortiGate-80F v8.0.3,build0253,release\r\n",
     "8.0.3 build0253", "FortiGate-80F"),
    # Only FortiADC prints a second, empty Version line.
    ("fortios", "get system status", STATUS.format("FortiGate", "8.0.3", "0253"), None, None),
    ("fortiadc", "get system status", STATUS.format("FortiADC", "7.6.7", "0676"), "7.6.7 build0676", "FortiADC-VM64"),
    ("fortiadc", "get system status", STATUS.format("FortiGate", "7.6.7", "0676"), None, None),
    ("ruckus_unleashed", "show sysinfo", UNLEASHED, "200.15.6.212 build 27", "R610"),
    ("exos", "show version", "Image   : ExtremeXOS version 33.7.1.6 33.7.1.6-patch1-32 by release-manager\r\n",
     "33.7.1.6-patch1-32", None),
])
def test_observe_cli_reads_the_answer_through_the_plugin(os, command, output, version, model):
    for answer in (output, output.encode()):
        with warnings.firmware_result():
            warnings.observe_cli("device", os, command, 0, answer)
            assert (warnings.observed_version("device"), warnings.observed_model("device")) == (version, model)


def test_core_asks_the_plugin_at_every_use(monkeypatch):
    row = firmware_ruckus.FIRMWARE_RECORDS["ruckus_unleashed"]
    monkeypatch.setitem(firmware_ruckus.FIRMWARE_RECORDS, "ruckus_unleashed",
                        row._replace(commands={"other"}, read=lambda output: ("192.0.2.4 build 5", output)))
    with warnings.firmware_result():
        warnings.observe_cli("device", "ruckus", "show sysinfo", 0, UNLEASHED)
        assert warnings.observed_identity("device") is None
        warnings.observe_cli("device", "ruckus", "other", 0, "R750")
        assert warnings.observed_version("device") == "192.0.2.4 build 5"
        assert warnings.observed_model("device") == "R750"


def test_show_switch_names_only_the_model_of_exos():
    with warnings.firmware_result():
        warnings.observe_cli("device", "exos", "show switch", 0, b"System Type:      X440G2-24t-10G4\r\n")
        assert warnings.observed_model("device") == "X440G2-24t-10G4"
        assert warnings.observed_identity("device") is None
        warnings.observe_cli("other", "cisco_ios", "show switch", 0, "System Type: X440G2-24t-10G4\n")
        assert warnings.observed_model("other") is None


def test_importing_core_loads_no_plugin():
    code = ("import sys\nimport netops_core.firmware_warnings\n"
            "print([m for m in sys.modules if m.startswith('netops_core.plugins')])")
    result = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=120)
    assert (result.returncode, result.stdout.strip()) == (0, "[]"), result.stderr


@pytest.mark.parametrize("first", [
    "netops_core.firmware_warnings", "netops_core.registry", *(module.__name__ for module in (
        firmware_fortinet, firmware_extreme, firmware_ruckus))])
def test_any_import_order_works_in_a_fresh_interpreter(first):
    code = (f"import {first}\nfrom netops_core import firmware_warnings, registry\n"
            "assert all(registry.firmware_records(os).commands for os in ('fortios', 'exos', 'ruckus_unleashed'))\n"
            "assert firmware_warnings.observed_version('device') is None\n")
    result = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
