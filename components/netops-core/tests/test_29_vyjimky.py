"""Compare the Admin's direct (1.0.28) exception contract with both switch host views."""

from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest


def test_switch_services():
    # A fresh interpreter keeps the registry, deferred host bindings and caches local.
    subprocess.run([sys.executable, "-B", str(Path(__file__).resolve())], check=True, timeout=120)


def check_services():
    from netops_core import api, host, registry, transport_access
    from netops.bootstrap import provide_admin_configuration
    from netops_admin import access, errors, execute, plugin_host

    provide_admin_configuration()
    assert {api.Family.ARISTA, api.Family.JUNIPER} <= registry.native_families()

    def fail(*args, **kwargs):
        raise make_error()

    def inject(protocol, module, *, renamed=None, sources=None, wrap=None):
        # Replace the role functions BEFORE binding. Keep the actual protocols,
        # aliases, wrappers, data, exception classes and nested service groups.
        members = host.bind_group(protocol, module, renamed=renamed, sources=sources)
        for name, value in vars(members).items():
            if callable(value) and not isinstance(value, type):
                setattr(members, name, fail)
        return host.bind_group(protocol, members, wrap=wrap)

    def services(group, prefix=""):
        for name, value in vars(group).items():
            if isinstance(value, SimpleNamespace):
                yield from services(value, prefix + name + ".")
            elif callable(value) and not isinstance(value, type):
                yield prefix + name, value

    def signature(error):
        return type(error), error.args, vars(error)

    # The host resolves these callbacks at call time, after bind_group.
    execute._count_rejection = fail
    execute._wait_for_ios_enrollment_expiry = fail
    plugin_host.bind_group = inject
    for platform, supplier in (("eos", plugin_host._eos_host), ("junos", plugin_host.host)):
        bound = dict(services(supplier()))
        assert {"execute.finish", "execute.step", "execute.settle_after_expiry", "engine.verify",
                "access.operation", "access.fresh_ssh_readback", "public_output.response"} <= bound.keys()
        if platform == "eos":
            assert "execute.cycle_margin._refused" in bound
        else:
            assert "execute.restarted_end" in bound
        cases = (
            (lambda: access.AccessError("connection lost", 3), api.AccessError),
            (lambda: TimeoutError("deadline"), TimeoutError),
            (lambda: errors.Rejected(["refused"], reason_codes=["plan_changed"],
                                     reason_details=[{"code": "plan_changed"}]), api.Rejected),
            (access.SSHConnectionRefused, transport_access.SSHConnectionRefused),
        )
        for make_error, plugin_type in cases:
            # The released modules called the role function directly.
            with pytest.raises(Exception) as direct:
                fail()
            for name, invoke in bound.items():
                with pytest.raises(type(direct.value)) as returned:
                    with plugin_host.converting():
                        try:
                            if name == "execute.count_rejection":
                                invoke(object())
                            else:
                                invoke()
                        except Exception as inside:
                            assert type(inside) is plugin_type, (platform, name, type(inside))
                            raise
                assert signature(returned.value) == signature(direct.value), (platform, name)
        print(platform, len(bound), "services x", len(cases), "errors")


if __name__ == "__main__":
    check_services()
