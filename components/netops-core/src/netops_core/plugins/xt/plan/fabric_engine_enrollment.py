"""Read-only Fabric Engine enrollment evidence for the Admin execution adapter."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from netops_core import tested
from netops_core.session import SessionError

from .. import verified_builds
from ..adapter import fabric_engine_save as save
from ..identity import fabric_engine, tested_builds

PROTOCOL = "netops-fabric-engine-enrollment/1"
# Scheduling and cancel have been verified on these builds: the virtual image and the
# physical 5320-48T-8XE and 4220-12P-4X (same question, countdown and cancel reply, uptime unchanged).
_GUARD_BUILDS = frozenset(verified_builds("fabric_engine", tested_builds.FE_VERIFIED))


@dataclass(frozen=True)
class Enrollment:
    binding: str
    identity: fabric_engine.Identity
    writer_login: str
    check_login: str | None
    # show software of the check account: it also carries the state of the scheduled reset.
    check_software: str | None = field(default=None, repr=False, compare=False)

    def firmware_support(self):
        return self.identity.firmware_support()


def require_write_firmware(observed):
    if not tested.is_tested(observed.firmware_support()) or (observed.model, observed.build) not in _GUARD_BUILDS:
        raise save.reject("fabric_engine_guard_unverified",
                          "Fabric Engine writes require a build with verified reset scheduling and cancellation")


def identity(shell, *, software=None):
    if software is None:
        software = save.read(shell, fabric_engine.SOFTWARE)
    value = fabric_engine.identity(save.read(shell, fabric_engine.SYS_INFO), software)
    if value is None or value.build is None:
        raise save.reject("fabric_engine_identity_unverified", "Fabric Engine model and active build could not be verified")
    return value


def _capabilities(shell, flags):
    try:
        query = fabric_engine.account_query(shell.login)
    except ValueError:
        raise save.reject("fabric_engine_role_unverified", "The Fabric Engine ACLI login cannot be verified") from None
    info = save.read(shell, fabric_engine.CLI_INFO)
    accounts = save.read(shell, query)
    return fabric_engine.capabilities(info, flags, login=shell.login, accounts=accounts)


def enroll(writer, *, target, firmware, checker=None):
    """Bind pinned sessions and read evidence; G7 persists the returned enrollment."""
    for shell in (writer, checker):
        if shell is None:
            continue
        try:
            prompt = shell.enable()
        except SessionError:
            raise save.reject("fabric_engine_enable_unverified", "Fabric Engine Privileged EXEC is unavailable") from None
        if prompt.mode != "privileged_exec":
            raise save.reject("fabric_engine_enable_unverified", "Fabric Engine Privileged EXEC is unavailable")
    observed = identity(writer)
    if firmware not in (observed.version, observed.build):
        raise save.reject("fabric_engine_identity_changed", "Fabric Engine firmware differs from the enrolled target")
    require_write_firmware(observed)
    flags = save.read(writer, fabric_engine.BOOT_FLAGS)
    role = _capabilities(writer, flags)
    if role.role != "rwa" or role.write is not True:
        raise save.reject("fabric_engine_role_unverified", "Fabric Engine reset and save require the measured classic rwa role")
    check_login = check_software = None
    if checker is not None:
        check_login = checker.login
        check_software = save.read(checker, fabric_engine.SOFTWARE)
        if (check_login == writer.login or identity(checker, software=check_software) != observed
                or _capabilities(checker, flags).read is not True):
            raise save.reject("fabric_engine_check_unverified", "The independent Fabric Engine check account could not be verified")
    binding = save.digest({"protocol": PROTOCOL, "target": target, "identity": asdict(observed),
                           "writer": writer.login, "check": check_login})
    return Enrollment(binding, observed, writer.login, check_login, check_software)
