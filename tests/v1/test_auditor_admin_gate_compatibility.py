from pathlib import Path
import unittest

from netops_admin import audit_gate
from netops_auditor import engine, management
from netops_auditor.plugin_host import xt_layer
from netops_core.plugins.ft.identity import fortios as l1_fortios

l1_exos = xt_layer("audit.l1_exos")


# Byte copies of components/netops-auditor/tests/fixtures/{exos,fortios}_clean.conf: tests/v1 ships
# in the image without components/.
FIXTURES = Path(__file__).resolve().parent / "fixtures"


class AuditorAdminGateCompatibility(unittest.TestCase):
    def test_legacy_catalog_engine_and_admin_pre_post(self):
        for platform, parser in (("exos", l1_exos), ("fortios", l1_fortios)):
            text = (FIXTURES / (platform + "_clean.conf")).read_text()
            if platform == "exos":
                text += "# Module thttpd configuration.\ndisable web http\n"
            with self.subTest(platform=platform):
                for policy in (None, management.validate_policy({"version": 1, "platform": platform}, platform)):
                    found, statuses = engine.evaluate(parser.parse(text), "example", "switch",
                                                      engine.load_catalog(platform), policy)
                    self.assertEqual(found, ())
                    self.assertTrue(statuses)
                    before = audit_gate.baseline(platform, text, "switch", policy)
                    self.assertEqual(audit_gate.new_blocking(platform, before, text, "switch", policy), [])

    def test_fortiadc_live_context_is_the_admin_gate_input(self):
        # U1b: Admin evaluates the FortiADC rules only on a live read with the context of exactly that text.
        # The real 7.6.7 export holds the system administrator `admin` (full scope from the same export).
        from netops_admin.errors import Rejected
        from netops_auditor import fortiadc_audit

        raw = (FIXTURES / "fortiadc_7_6_7_full_export.conf").read_bytes()
        audited = fortiadc_audit.audited(("FortiADC-KVM", "7.6.7", "0676"), raw, "admin")
        self.assertEqual(audited.integrity_reason, "")
        with self.assertRaises(Rejected) as caught:
            audit_gate.baseline("fortiadc", audited.text, "adc", None)
        self.assertEqual(caught.exception.reason_codes, ["fortiadc_audit_unreadable"])
        before = audit_gate.baseline("fortiadc", audited.text, "adc", None, context=audited.context)
        self.assertEqual(audit_gate.finding_count(before), 2)
        self.assertEqual(audit_gate.unevaluated(before),
                         {"fortiadc.tls.factory-certificate": "factory-provenance-unproven"})
        self.assertEqual(audit_gate.new_blocking("fortiadc", before, audited.text, "adc", None,
                                                 context=audited.context), [])
