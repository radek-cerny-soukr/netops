import unittest
from types import SimpleNamespace

from netops_admin.import_state import enrollment_option, pending


class PendingTests(unittest.TestCase):
    def test_scopes(self):
        choices = {"linux": "--linux", "ruckus_zoneflex": "--zoneflex", "fabric_engine": "--fabric-engine",
                   "fortios": "--probe VALUE", "exos": "--probe VALUE"}
        config = SimpleNamespace(devices={key: SimpleNamespace(platform=key) for key in choices})
        self.assertEqual([(key, enrollment_option(platform)) for key, platform in pending(config)],
                         sorted(choices.items()))
