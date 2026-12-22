"""The audit gate on an ExtremeXOS switch that runs the default HTTP listener.

ExtremeXOS leaves `enable web http` out of `show configuration` because HTTP is on by default; the
whole `thttpd` module is printed when HTTPS is enabled. Measured read-only on EXOS-VM 33.6.1.14,
X440G2-12p-10G4 and X435-8P-4S 33.7.1.6 (fixtures/exos_default_http).
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import replace
from pathlib import Path

import pytest

from fake_exos import FakeExos
from test_execute_exos import make_runtime
from netops_admin import admin_accounts, audit_gate, enrollment, execute, plugin_host
from netops_admin.errors import Rejected
from netops_admin.state import write_atomic

checks_exos = plugin_host.xt_layer("audit.checks_exos")
RULE = "exos.mgmt.http-enabled"
TESTS = Path(__file__).parent
MEASURED = TESTS / "fixtures/exos_default_http"
# The anonymised normal dump of X440G2-12p-10G4 33.7.1.6; its first line is the paging notice of the capture.
GOLDEN = (TESTS / "golden/exos/33.7.1.6-patch1-11/X440G2-12p-10G4/show-configuration"
          / "X440-G2-12p-10G4__normal-redacted-secrets.conf").read_text().split("\n", 1)[1]
NEXT_MODULE = "#\n# Module twamp configuration.\n"
THTTPD_HEADER = "#\n# Module thttpd configuration.\n"
BLOCK = re.compile(r"(?m)^(?=#\n# Module \S+ configuration\.\n)")


def thttpd(device="exosvm-33.6.1.14"):
    """The thttpd module of the normal dump as the switch printed it."""
    return (MEASURED / ("%s__show-configuration-thttpd.txt" % device)).read_text()


def http_findings(before):
    return [value for key, value in before.items() if value[0] == RULE and not key.startswith(audit_gate.UNEVALUATED)]


def test_the_measured_switch_prints_http_only_in_the_detailed_dump():
    for device in ("exosvm-33.6.1.14", "x440g2-12p-10g4-33.7.1.6", "x435-8p-4s-33.7.1.6"):
        detail = (MEASURED / ("%s__show-configuration-thttpd-detail.txt" % device)).read_text()
        web = (MEASURED / ("%s__show-management-web.txt" % device)).read_text()
        assert "enable web http\n" not in thttpd(device) and "enable web http\n" in detail
        assert web.startswith("Web access                       : Enabled (tcp port 80)")
        assert thttpd(device) in GOLDEN


def test_the_default_http_listener_is_a_baseline_finding_and_not_a_new_one():
    before = audit_gate.baseline("exos", GOLDEN, "sw")
    assert [value[:2] for value in http_findings(before)] == [(RULE, "medium")]
    assert RULE not in audit_gate.unevaluated(before)
    audit_gate.evaluate("exos", GOLDEN, None, "vlan", before)
    assert audit_gate.new_blocking("exos", before, GOLDEN, "sw") == []


def test_http_turned_off_leaves_no_finding():
    # Derived: a setting that differs from the default is printed in its module.
    text = GOLDEN.replace("enable web https\n", "disable web http\nenable web https\n", 1)
    assert http_findings(audit_gate.baseline("exos", text, "sw")) == []


def test_http_turned_on_after_the_baseline_is_a_new_blocking_finding():
    off = GOLDEN.replace("enable web https\n", "disable web http\nenable web https\n", 1)
    assert audit_gate.new_blocking("exos", audit_gate.baseline("exos", off, "sw"), GOLDEN, "sw") == [RULE]


def test_a_dump_that_ends_inside_the_thttpd_module_stays_refused():
    cut = GOLDEN[:GOLDEN.index(NEXT_MODULE)]
    with pytest.raises(audit_gate.Incomplete) as refused:
        audit_gate.baseline("exos", cut, "sw")
    assert "%s (http-listener-unproven)" % RULE in refused.value.reasons[0]


def documented_order(text):
    """The modules of a dump in the order that the measured switches print them."""
    head, *blocks = BLOCK.split(text)
    return head + "".join(sorted(blocks, key=lambda block: checks_exos._MODULE_RANK[block.split()[3]]))


class DefaultHttpSwitch(FakeExos):
    """The simulated switch with the thttpd module that the measured switches print (HTTPS on, HTTP default),
    its modules in the measured order."""

    def __init__(self, module):
        super().__init__()
        lines = module.splitlines()
        assert module == "" or lines[:3] == ["#", "# Module thttpd configuration.", "#"]
        self.thttpd = lines[3:]

    def snapshot(self):
        return documented_order(super().snapshot())


def ready(tmp_path, module):
    target = DefaultHttpSwitch(module)
    runtime = make_runtime(tmp_path, target)
    runtime.store.clear_enrollment("sw")
    status = tmp_path / "export.json"
    status.write_text(json.dumps({"updated_at": time.time(), "pending": 0}))
    runtime.config = replace(runtime.config, export_status_file=str(status))
    runtime.notifier = lambda record: "sent"
    return runtime, target


@pytest.mark.parametrize("device", ["exosvm-33.6.1.14", "x435-8p-4s-33.7.1.6"])
def test_enrollment_passes_on_the_default_http_listener_and_reports_it(tmp_path, device):
    runtime, target = ready(tmp_path, thttpd(device))
    before = target.snapshot()
    assert "# Module thttpd configuration." in before and "web http\n" not in before
    record = enrollment.run(runtime, "sw", "3998")
    assert (record["result"], record["enrollment"]) == ("reverted", "valid")
    assert [value[:2] for value in http_findings(record["audit_before"])] == [(RULE, "medium")]
    passed = [step["detail"] for step in record["steps"] if step["step"] == "audit_passed"]
    assert passed and "findings before, none new" in passed[0]
    assert target.snapshot() == before


def test_enrollment_rewrites_a_non_eos_baseline_as_before(tmp_path):
    # Only EOS reads the 1.0.16 marker; the same assertions pass against 1.0.17 before the EOS recovery.
    runtime, target = ready(tmp_path, thttpd())
    device = runtime.config.devices["sw"]
    accounts = admin_accounts.observe(runtime, execute._adapter(device.platform), target, device, target.snapshot())
    write_atomic(runtime.store.baselines / "sw.json", {"device": "sw", "accounts": accounts,
                                                       "eos_legacy_profiles": "1.0.15"})

    record = enrollment.run(runtime, "sw", "3998")

    assert (record["result"], record["enrollment"]) == ("reverted", "valid")
    assert runtime.store.baseline_document("sw") == {"device": "sw", "accounts": accounts}


def test_enrollment_is_refused_when_the_dump_ends_inside_the_thttpd_module(tmp_path):
    # Nothing after the thttpd module shows that the module was printed to its end.
    runtime, target = ready(tmp_path, thttpd())
    target.snapshot = lambda: DefaultHttpSwitch.snapshot(target).split(NEXT_MODULE)[0]
    assert target.snapshot().endswith("enable web https\n")
    with pytest.raises(Rejected, match="http-listener-unproven"):
        enrollment.run(runtime, "sw", "3998")
    assert runtime.store.enrollment("sw") is None


# The audit gate takes the HTTP default only from the measured form of the dump.
# A malformed or truncated dump is refused at the baseline and at a later check.
CUT = GOLDEN[:GOLDEN.index(NEXT_MODULE)]
FORGED = {
    "unknown-module": CUT + "#\n# Module bogus configuration.\n#\n",
    "successor-skipped": CUT + "#\n# Module upm configuration.\n#\n",
    "earlier-module-after-thttpd": CUT + "#\n# Module aaa configuration.\n#\n",
    "successor-before-thttpd": GOLDEN.replace(NEXT_MODULE, "#\n# twamp moved\n", 1).replace(
        THTTPD_HEADER, NEXT_MODULE + "#\n" + THTTPD_HEADER, 1),
    "repeated-thttpd": CUT + THTTPD_HEADER + "#\n" + GOLDEN[GOLDEN.index(NEXT_MODULE):],
    "repeated-successor": GOLDEN.replace(NEXT_MODULE, NEXT_MODULE + "#\n" + NEXT_MODULE, 1),
    "malformed-header": CUT + "#\n#  Module twamp configuration.\n#\n",
    "carriage-return": CUT + "#\r\n# Module twamp configuration.\r\n#\r\n",
    "unterminated-header": CUT + "#\n# Module twamp configuration.",
    "cut-inside-thttpd": CUT,
}


def refused(call):
    with pytest.raises(audit_gate.Incomplete) as error:
        call()
    assert "%s (http-listener-unproven)" % RULE in error.value.reasons[0]
    return error.value


def test_the_documented_boundary_is_a_baseline_finding():
    for text in (GOLDEN, CUT + NEXT_MODULE):
        assert [value[:2] for value in http_findings(audit_gate.baseline("exos", text, "sw"))] == [(RULE, "medium")]


@pytest.mark.parametrize("variant", sorted(FORGED))
def test_a_forged_reordered_or_repeated_boundary_is_refused_at_the_baseline_and_after_it(variant):
    text = FORGED[variant]
    refused(lambda: audit_gate.baseline("exos", text, "sw"))
    before = audit_gate.baseline("exos", GOLDEN, "sw")
    refused(lambda: audit_gate.evaluate("exos", text, None, "vlan", before))
    refused(lambda: audit_gate.new_blocking("exos", before, text, "sw"))


def test_enrollment_is_refused_on_a_forged_boundary(tmp_path):
    runtime, target = ready(tmp_path, thttpd())
    target.snapshot = lambda: DefaultHttpSwitch.snapshot(target).replace(
        NEXT_MODULE, "#\n# Module bogus configuration.\n", 1)
    with pytest.raises(Rejected, match="http-listener-unproven"):
        enrollment.run(runtime, "sw", "3998")
    assert runtime.store.enrollment("sw") is None


# Without the thttpd module or an HTTP command, the gate refuses the dump at the baseline and at a later check.
WITHOUT_THTTPD = GOLDEN.replace(thttpd("x440g2-12p-10g4-33.7.1.6"), "", 1)


def test_a_dump_without_the_thttpd_module_is_refused_at_the_baseline():
    assert "# Module thttpd" not in WITHOUT_THTTPD and "web http" not in WITHOUT_THTTPD
    error = refused(lambda: audit_gate.baseline("exos", WITHOUT_THTTPD, "sw"))
    assert error.summary == "1 mandatory rules: http-listener-unproven"
    assert not audit_gate.tolerated(audit_gate.BASELINE, RULE, {"status": "not-evaluated",
                                                                 "reason": "http-listener-unproven"})


def test_a_later_dump_without_the_thttpd_module_is_refused():
    before = audit_gate.baseline("exos", GOLDEN, "sw")
    refused(lambda: audit_gate.evaluate("exos", WITHOUT_THTTPD, None, "vlan", before))
    refused(lambda: audit_gate.new_blocking("exos", before, WITHOUT_THTTPD, "sw"))


def test_enrollment_is_refused_without_the_thttpd_module(tmp_path):
    runtime, target = ready(tmp_path, thttpd())
    target.snapshot = lambda: re.sub(r"#\n# Module thttpd configuration\.\n#\n(?:[^#].*\n)*", "",
                                     DefaultHttpSwitch.snapshot(target), count=1)
    assert "thttpd" not in target.snapshot() and "web http" not in target.snapshot()
    with pytest.raises(Rejected, match="http-listener-unproven"):
        enrollment.run(runtime, "sw", "3998")
    assert runtime.store.enrollment("sw") is None


def test_the_simulated_switch_prints_http_off():
    text = FakeExos().snapshot()
    assert "#\n# Module thttpd configuration.\n#\ndisable web http\n" + NEXT_MODULE in text
    assert http_findings(audit_gate.baseline("exos", text, "sw")) == []
