"""ExtremeXOS collection from universal hardware that prints the Switch Engine banner (5320, 4220).

The dumps are the anonymized live `show configuration` of a 5320-48T-8XE (ends with the vpex module) and a
4220-12P-4X (ends with the vsm module), both with 33.7.1.6-patch1-32; show version and show switch are the
anonymized captures of the same switches.
"""
from pathlib import Path

import pytest

from netops_core import firmware_warnings
from netops_core.api import Family
from netops_core.identity import image_banners
from netops_auditor import collect, engine, platforms
from netops_auditor.plugin_host import xt_layer
from test_channel_events_on_failure import DEVICE, TENANT
from test_multiplatform_collect import (
    EXOS_DUMP, EXOS_SHOW, EXOS_SWITCH, EXOS_VERSION, EXOS_VERSION_ANSWER, X440_SWITCH, Transport, proven,
)

DUMPS = Path(__file__).resolve().parent / "fixtures/exos-switch-engine"
CAPTURES = Path(__file__).resolve().parents[2] / (
    "netops-helper/tests/fixtures/real/exos/switch-engine_33.7.1.6-patch1-32")
SWITCHES = {
    "5320": ("5320-48T-8XE__show-configuration.conf", "5320-48T-8XE-SwitchEngine", "vpex"),
    "4220": ("4220-12P-4X__show-configuration.conf", "4220-12P-4X-SwitchEngine", "vsm"),
}


def answers(switch):
    dump, _, _ = SWITCHES[switch]
    return ((DUMPS / dump).read_bytes(), (CAPTURES / f"{switch}-version.out").read_bytes(),
            (CAPTURES / f"{switch}-switch.out").read_bytes())


def exos_collect(data, version, switch):
    transport = Transport(EXOS_SHOW, data, {EXOS_VERSION: version, EXOS_SWITCH: switch})
    with firmware_warnings.firmware_result() as finish:
        snapshot, _ = transport.collect("exos")
        warnings = finish({}).get("warnings", [])
    return snapshot, transport, warnings


@pytest.mark.parametrize("switch", sorted(SWITCHES))
def test_switch_engine_dump_proves_modules_before_its_last_module(switch):
    data, version, switch_text = answers(switch)
    _, model, last = SWITCHES[switch]
    assert model.encode() in switch_text and b"Extreme Networks Switch Engine version" in version
    snapshot, transport, warnings = exos_collect(data, version, switch_text)
    assert transport.commands == [EXOS_SHOW, EXOS_VERSION, EXOS_SWITCH]
    metadata = snapshot.metadata
    assert metadata.complete and not metadata.integrity_reason
    assert metadata.identity.model == SWITCHES[switch][1]
    assert metadata.identity.version == "33.7.1.6-patch1-32"
    assert metadata.tree.modules[0] == "devmgr" and metadata.tree.modules[-1] == last
    assert proven(metadata) == set(metadata.tree.modules) - {last}
    assert metadata.visibility(last).state == "unproven"
    # 33.7.1.6-patch1-32 on the 5320-48T-8XE and the 4220-12P-4X has live evidence of all three roles (1.0.18):
    # show switch names the model and the build is tested, so the collection carries no firmware warning.
    assert warnings == []


@pytest.mark.parametrize("switch", sorted(SWITCHES))
def test_switch_engine_live_collect_evaluates_the_catalog(switch):
    data, version, switch_text = answers(switch)
    snapshot, _, _ = exos_collect(data, version, switch_text)
    context = platforms.AuditContext(snapshot=snapshot.metadata, live=True)
    rules = tuple(engine.load_catalog("exos"))
    _, states = engine.evaluate(snapshot.metadata.tree, TENANT, DEVICE, rules, context=context)
    evaluated = [rule for rule, (state, _) in states.items() if state == engine.EVALUATED]
    # Without audit_intent the rules the intent drives (the saved comparison, PoE, LAG, port roles, ...)
    # read nothing and are not evaluated; the live re-test counted them among the 24 evaluated rules.
    by_intent = {rule.id for rule in rules if engine.rule_engine().checks[rule.check].applies is not None}
    assert "exos.mgmt.unsaved-configuration" in by_intent and len(by_intent) == 14
    assert {states[rule] for rule in by_intent} == {(engine.NOT_EVALUATED, "policy-not-configured")}
    assert len(rules) == 27 and len(evaluated) >= 10, states


@pytest.mark.parametrize("switch", sorted(SWITCHES))
def test_switch_engine_dump_cut_before_its_last_module_is_incomplete(switch):
    data, version, switch_text = answers(switch)
    last = SWITCHES[switch][2]
    header = b"# Module %s configuration.\n" % last.encode()
    cut = data.split(header, 1)[0]
    assert cut != data
    assert not exos_collect(cut, version, switch_text)[0].metadata.complete


@pytest.mark.parametrize("model", [b"5320-24T-8XE-SwitchEngine", b"4220-24P-4X-SwitchEngine", b"5420F-48P-4XE-SwitchEngine"])
def test_unmeasured_switch_engine_model_is_recognised_but_stays_unknown_end(model):
    data, version, switch_text = answers("5320")
    switch_text = switch_text.replace(b"5320-48T-8XE-SwitchEngine", model)
    assert xt_layer("audit.exos_collect").EXOS_MODEL.search(switch_text.decode()).group(1).encode() == model
    snapshot, _, _ = exos_collect(data, version, switch_text)
    assert snapshot.metadata.integrity_reason == "unknown-end-format"


def test_extremexos_banner_is_unchanged():
    snapshot, _, warnings = exos_collect(EXOS_DUMP, EXOS_VERSION_ANSWER, X440_SWITCH)
    assert snapshot.metadata.complete and warnings == []
    banners = image_banners(Family.EXTREME, EXOS_VERSION_ANSWER.decode())
    assert [(banner.number, banner.release) for banner in banners] == [("33.7.1.6", "33.7.1.6-patch1-11")]


@pytest.mark.parametrize("switch", sorted(SWITCHES))
def test_cli_collect_names_the_identity_and_firmware_support_in_collection(tmp_path, monkeypatch, capsys, switch):
    # the EXOS collection carried no firmware_support, version or model (Fabric Engine and
    # Ruckus do); the warning was the only trace of the identity read.
    import json
    from test_exos_operator_intent import LAG_INTENT, collect_report

    data, version, switch_text = answers(switch)
    transport = Transport(EXOS_SHOW, data, {EXOS_VERSION: version, EXOS_SWITCH: switch_text})
    rc, output, _ = collect_report(tmp_path, monkeypatch, capsys, transport, LAG_INTENT)
    report = json.loads(output.out)
    gathered = report["collection"]
    assert (gathered["model"], gathered["version"]) == (SWITCHES[switch][1], "33.7.1.6-patch1-32")
    support = gathered["firmware_support"]
    assert (support["status"], support["model"], support["device_version"]) == (
        "tested", SWITCHES[switch][1], "33.7.1.6-patch1-32")
    assert not [item for item in report.get("warnings", ()) if item["code"] == "firmware_untested"]


def test_cli_collect_of_an_unmeasured_switch_engine_model_names_it_in_the_warning(tmp_path, monkeypatch, capsys):
    import json
    from test_exos_operator_intent import LAG_INTENT, collect_report

    data, version, switch_text = answers("5320")
    switch_text = switch_text.replace(b"5320-48T-8XE-SwitchEngine", b"5420F-48P-4XE-SwitchEngine")
    transport = Transport(EXOS_SHOW, data, {EXOS_VERSION: version, EXOS_SWITCH: switch_text})
    _, output, _ = collect_report(tmp_path, monkeypatch, capsys, transport, LAG_INTENT)
    report = json.loads(output.out)
    gathered = report["collection"]
    assert (gathered["model"], gathered["firmware_support"]["status"]) == ("5420F-48P-4XE-SwitchEngine", "untested")
    [warning] = [item for item in report["warnings"] if item["code"] == "firmware_untested"]
    assert (warning["model"], warning["device_version"]) == (gathered["model"], "33.7.1.6-patch1-32")


def test_cli_collect_of_a_tested_x435_names_its_tested_identity(tmp_path, monkeypatch, capsys):
    import json
    from test_exos_operator_intent import LAG_INTENT, collect_report
    from test_multiplatform_collect import X435_DUMP, X435_SWITCH, X435_VERSION

    transport = Transport(EXOS_SHOW, X435_DUMP, {EXOS_VERSION: X435_VERSION, EXOS_SWITCH: X435_SWITCH})
    _, output, _ = collect_report(tmp_path, monkeypatch, capsys, transport, LAG_INTENT)
    report = json.loads(output.out)
    gathered = report["collection"]
    assert gathered["version"] == "33.7.1.6-patch1-11" and gathered["model"].startswith("X435-8P-4S")
    assert gathered["firmware_support"]["status"] == "tested"
    assert "warnings" not in report or not report["warnings"]
