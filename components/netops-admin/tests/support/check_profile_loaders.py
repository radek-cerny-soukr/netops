"""Observe loader identity after pytest has set up each real test in the isolated cache check."""
from netops_admin import execute, profiles

original = profiles.load_profiles


def pytest_runtest_call(item):
    # Import a consumer after fixture setup in the cached control, then check it on subsequent items.
    from netops_admin import linux_admin

    if item.path.name == "test_profiles_cache_fixture.py":
        assert profiles.load_profiles is not original
        assert linux_admin.load_profiles is profiles.load_profiles
    else:
        assert profiles.load_profiles is original
        assert execute.load_profiles is original
        assert linux_admin.load_profiles is original
        print("original loader", item.nodeid)
