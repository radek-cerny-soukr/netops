"""EOS plan resources and their released enrollment manifest."""

import hashlib
import json
import subprocess
import sys
from importlib.resources import files

from netops_core.plugins.ar import plan
from netops_core.readiness import profile_manifest


def test_eos_profiles_are_readable_without_registration_or_roles():
    script = """
import sys
from importlib.resources import files
from netops_core import plugins
from netops_core.plugins.ar import plan

profiles = files(plan) / "profiles"
assert (profiles / "eos-vlan.json").read_bytes()
assert not {"PACKAGES", "PLUGINS"}.intersection(vars(plugins))
assert not plugins._ROLES
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert {name for name in sys.modules if name.startswith("netops_core.plugins.")} == {
    "netops_core.plugins.ar", "netops_core.plugins.ar.plan"
}
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


def test_eos_profile_names_and_bytes_match_the_released_catalog():
    directory = files(plan) / "profiles"
    paths = sorted(directory.iterdir(), key=lambda path: path.name)
    assert len(paths) == 48
    for path in paths:
        profile = json.loads(path.read_bytes())
        assert profile["platform"] == "eos"
        assert path.name == f"eos-{profile['table']}.json"

    # SHA-256 of the filename-ordered sha256sum listing from the 1.0.28 Admin catalog.
    manifest = profile_manifest((path.name, path.read_bytes()) for path in paths)
    listing = "".join(f"{digest}  {name}\n" for name, digest in manifest.items())
    assert hashlib.sha256(listing.encode()).hexdigest() == "f40622c669334137ebca0b2478a66aedae034048e52ba2dd6c9d7bd424af8dbe"
