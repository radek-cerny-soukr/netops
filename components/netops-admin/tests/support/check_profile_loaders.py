"""Observe loader identity after pytest has set up each real test in the isolated cache check."""
import importlib.util
import sys

from netops_admin import execute, profiles

original = profiles.load_profiles
# A free name: collection already imports changeset.model itself, so only a separate copy is a late import.
LATE = "netops_admin._late_model"


def pytest_runtest_call(item):
    # Import a consumer after fixture setup in the cached control, then check it on subsequent items.
    from netops_admin import plugin_host
    from netops_admin.changeset import model

    if item.path.name == "test_profiles_cache_fixture.py":
        assert profiles.load_profiles is not original
        assert model.load_profiles is profiles.load_profiles
        assert LATE not in sys.modules
        spec = importlib.util.spec_from_file_location(LATE, model.__file__)
        late = sys.modules[LATE] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(late)
        assert late.load_profiles is profiles.load_profiles
    else:
        assert profiles.load_profiles is original
        assert execute.load_profiles() == original()  # reads profiles.load_profiles at the call
        assert model.load_profiles is original
        assert sys.modules[LATE].load_profiles is original
        # the Linux plugin takes the loader from the Admin host
        assert plugin_host.host().profiles.load_profiles.__wrapped__ is original
        print("original loader", item.nodeid)
