"""Every test of the embedded operational CLI modules is discovered exactly once (no test class imported into a
sibling module, as the shared render helper once was)."""
import collections
from pathlib import Path
import unittest

MODULES = (
    'test_config_embedded_operational',
    'test_config_embedded_operational_actual802',
    'test_config_embedded_operational_families',
    'test_config_embedded_operational_get_aliases',
    'test_config_embedded_operational_shell',
)

# The five methods of EmbeddedOperationalCLI that four sibling modules once imported along with the class:
# the loss of any one of them must fail the test.
ORIGINAL_METHODS = (
    'test_operational_script_is_also_shown_in_automation_action',
    'test_credential_argument_not_known_to_the_redactor_never_appears',
    'test_forbidden_secret_as_operational_argument_never_appears',
    'test_known_secret_argument_is_redacted_without_hiding_public_arguments',
    'test_known_secret_inside_fixed_prefix_is_never_rendered',
)


def leaves(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from leaves(item)
        else:
            yield item


class EmbeddedOperationalDiscovery(unittest.TestCase):
    def test_each_test_method_is_discovered_once_in_its_own_module(self):
        loader = unittest.TestLoader()
        # the same top level directory discovery of the shards uses: modules are imported by their bare names
        found = collections.Counter()
        for module in MODULES:
            self.assertTrue((Path(__file__).parent / (module + '.py')).is_file(), module)
            suite = loader.loadTestsFromName(module)
            tests = list(leaves(suite))
            self.assertTrue(tests, module)
            for test in tests:
                self.assertEqual(type(test).__module__, module,
                                 '%s collects %s from another module' % (module, test.id()))
                found[(type(test).__qualname__, test._testMethodName)] += 1
        repeated = sorted(key for key, count in found.items() if count != 1)
        self.assertEqual(repeated, [])
        for method in ORIGINAL_METHODS:
            self.assertEqual(found[('EmbeddedOperationalCLI', method)], 1, method)


if __name__ == '__main__':
    unittest.main()
