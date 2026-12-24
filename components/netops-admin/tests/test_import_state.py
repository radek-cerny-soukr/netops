import unittest
from types import SimpleNamespace

from netops_admin import enrollment, profiles
from netops_admin.import_state import (_OWN_ENROLLMENT, PREDECESSOR_PROFILES, changed_profiles, enrollment_option, pending,
                                       platform)


class PendingTests(unittest.TestCase):
    def test_scopes(self):
        choices = {"linux": "--linux", "ruckus_zoneflex": "--zoneflex", "fabric_engine": "--fabric-engine",
                   "fortios": "--probe VALUE", "exos": "--probe VALUE"}
        config = SimpleNamespace(devices={key: SimpleNamespace(platform=key) for key in choices})
        self.assertEqual([(key, enrollment_option(platform)) for key, platform in pending(config)],
                         sorted(choices.items()))
        # Every Admin platform of the one table has exactly one enrollment command.
        self.assertEqual({name: enrollment_option(name) for name in profiles.PLATFORMS},
                         {name: choices.get(name, "--probe VALUE") for name in profiles.PLATFORMS})

    def test_own_enrollments_bind_the_profiles_the_common_binding_leaves_out(self):
        # import_state repeats what enrollment binds; the import summary would count devices wrongly after a change.
        manifest = enrollment.profile_manifest()
        own = tuple(prefix for _, prefixes in _OWN_ENROLLMENT.values() for prefix in prefixes)
        self.assertEqual({name for name in manifest if name.startswith(own)},
                         manifest.keys() - enrollment._bound_profiles(manifest).keys())

    def test_device_platform_is_an_admin_platform_of_the_table(self):
        self.assertEqual([platform(name) for name in profiles.PLATFORMS], list(profiles.PLATFORMS))
        # Admin configuration accepted no inventory alias in 1.0.24; anything else is outside the table.
        for value in ("extreme_exos", "voss", "fabric-engine", "cisco_ios", "unknown", "", None, 1):
            self.assertIsNone(platform(value), value)


class ChangedProfileTests(unittest.TestCase):
    def test_the_29_switch_engine_profiles_changed_since_1_0_24(self):
        previous = PREDECESSOR_PROFILES["1.0.24"]
        current = enrollment.profile_manifest()
        self.assertEqual(len(previous), 29)
        self.assertTrue(all(name.startswith("exos-") and name in current and current[name] != digest
                            for name, digest in previous.items()))
        devices = ["fortios", "exos", "fabric_engine", "ruckus_zoneflex", "linux", "ios"]
        changed = changed_profiles("1.0.24", devices)
        self.assertEqual([name for name, _, _ in changed], sorted(previous))
        # Fabric Engine and ZoneFlex enrollments bind only their own profiles and Linux none; the others bind exos-*.
        self.assertEqual({(system, count) for _, system, count in changed},
                         {("exos, " + profiles.PLATFORM_NAMES["exos"], 3)})

    def test_other_source_releases_list_nothing(self):
        for version in ("1.0.23", "1.0.25", "1.0.22"):
            self.assertEqual(changed_profiles(version, ["exos"]), [])
