"""Parity of the live FortiADC audit (Auditor U1a) with run --snapshot-meta and with the Helper's scope check.

Same documented inputs give the same rule states and findings; the documented differences are tested apart:
live output names objects by identifier, and an account without is-system-admin is limited for the
filtered `system admin` rows (measured live on FortiADC-KVM 7.6.7 build0676).
"""
import hashlib
import json
import unittest
from pathlib import Path

from netops_auditor import checks_fortiadc, fortiadc_audit

from netops_core.plugins.ft.identity import fortios as l1_fortios
from netops_auditor.engine import evaluate, load_catalog
from netops_core.plugins.ft.disclosure import config_fortiadc
from netops_helper.config_buffers import Content

FIXTURES = Path(__file__).resolve().parent / "fixtures"
EXPORT = (FIXTURES / "fortiadc_7_6_7_full_export.conf").read_text(encoding="utf-8")
META = json.loads((FIXTURES / "fortiadc_7_6_7_full_export.meta.json").read_text(encoding="utf-8"))
RULES = load_catalog("fortiadc")


def content(text):
    data = text.encode("utf-8")
    return Content([data], len(data), hashlib.sha256(data).hexdigest())


def offline(text, limitations):
    digest = hashlib.sha256(text.encode()).hexdigest()
    meta = {"version": 1, "sha256": digest, "identity": {"platform": "FortiADC-KVM", "version": "7.6.7", "build": "0676"},
            "configuration_complete": not limitations, "visibility_limitations": sorted(limitations)}
    context = checks_fortiadc.build_context(meta, digest)
    return evaluate(l1_fortios.parse(text), "t", "adc", RULES, checks_fortiadc.attach({}, context))


class Parity(unittest.TestCase):
    def live(self, login):
        audited = fortiadc_audit.audited(checks_fortiadc.TESTED, EXPORT.encode(), login)
        self.assertEqual(audited.integrity_reason, "")
        findings, states = evaluate(audited.tree, "t", "adc", RULES, checks_fortiadc.attach({}, audited.context))
        return audited, findings, states

    def test_system_administrator_matches_run_with_the_same_complete_metadata(self):
        audited, live_findings, live_states = self.live("admin")
        self.assertEqual(audited.context.limitations, frozenset())
        offline_findings, offline_states = offline(EXPORT, [])
        factory = checks_fortiadc.FACTORY_RULE
        for states in (live_states, offline_states):
            status, reason = states[factory]
            self.assertTrue(checks_fortiadc.inherent_gap(factory, reason))
            states[factory] = (status, checks_fortiadc.REASON_FACTORY)
        self.assertEqual(live_states, offline_states)
        self.assertEqual(sorted(item.fingerprint() for item in live_findings),
                         sorted(item.fingerprint() for item in offline_findings))
        # Expected difference: live object keys are identifiers of the offline names.
        expected = sorted("%s/%s" % (item.section, checks_fortiadc.object_id(item.section, item.object_key.split("/")[1]))
                          + ("/" + item.object_key.split("/")[2] if item.object_key.count("/") > 1 else "")
                          for item in offline_findings if item.section != "identity")
        self.assertEqual(sorted(item.object_key for item in live_findings if item.section != "identity"), expected)

    def test_helper_metadata_differs_only_by_its_documented_value_limitation(self):
        self.assertEqual(META["visibility_limitations"], ["schema-fields-unverified"])
        digest = hashlib.sha256(EXPORT.encode()).hexdigest()
        helper = checks_fortiadc.build_context(checks_fortiadc.from_helper_metadata(META, digest), digest)
        self.assertEqual(helper.limitations, frozenset({"schema-fields-unverified"}))
        _findings, helper_states = evaluate(l1_fortios.parse(EXPORT), "t", "adc", RULES, checks_fortiadc.attach({}, helper))
        _audited, _live_findings, live_states = self.live("admin")
        # The value limitation blocks no rule: the evaluated set is the same.
        self.assertEqual({rule for rule, state in helper_states.items() if state[0] == "evaluated"},
                         {rule for rule, state in live_states.items() if state[0] == "evaluated"})

    def test_port_of_assess_matches_the_helper_except_the_filtered_admin_rows(self):
        for login in ("admin", "user01", "nobody"):
            helper = config_fortiadc.assess(content(EXPORT), login)["visibility_limitations"]
            tree = l1_fortios.parse(EXPORT)
            port = fortiadc_audit.assess(tree, login, checks_fortiadc.TESTED)
            if login == "user01":
                self.assertEqual(sorted(set(port) - {"admin-rows-unverified"}), helper)
                self.assertIn("admin-rows-unverified", port)
            else:
                self.assertEqual(port, helper)

    def test_full_capture_extent_matches_the_helper(self):
        self.assertTrue(config_fortiadc.full_capture_complete(content(EXPORT)))
        self.assertEqual(fortiadc_audit.validated(EXPORT.encode())[2], "")
        tail = "config security web-vulnerability-scanner integration\nend\n"
        cut = EXPORT.replace(tail, "")
        self.assertFalse(config_fortiadc.full_capture_complete(content(cut)))
        self.assertEqual(fortiadc_audit.validated(cut.encode())[2], "truncated")


if __name__ == "__main__":
    unittest.main()
