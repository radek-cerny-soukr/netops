"""The Fortinet part of the overview run: the VDOM scope of a FortiGate and the lost session of its reads.

The role keeps the budget, the shared order and the refusals; `call` is its call of a plugin operation, which turns the
errors of the plugin into those of the role."""

from . import fortios_vdom

# The refusals of a read for its VDOM scope.
SCOPE_REFUSALS = frozenset({"vdom_unverified", fortios_vdom.VDOM_ADMIN_GLOBAL})


def confirm_scope(auth, status, verified, scope, *, call):
    """Keep the verified identity and the proved VDOM scope of a FortiGate for the reads that follow."""
    if auth.ssh_platform != "fortinet":
        return
    scope["identity"] = verified
    try:
        found = call("vdom.scope", "fortinet", dict(status=status))
        scope["scope"] = call("vdom.require", "fortinet", dict(found=found, inventory=auth.read_inventory, status=status))
    except fortios_vdom.VdomRefused:
        scope["refused"] = True


def rest_refused(scope):
    """Whether a REST read lacks the proved root VDOM."""
    return bool(scope.get("refused") or (scope.get("scope") or {}).get("vdom", "root") != "root")


def session_lost(platform, spec, reader):
    """Whether the one session of the SSH reads of this target has ended."""
    return (platform in {"fortinet", "fortiadc"} and spec.transport == "ssh"
            and (reader.failure is not None or getattr(reader.cli, "_closed", False)))
