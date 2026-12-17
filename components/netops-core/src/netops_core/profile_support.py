"""Match profile and operation evidence against an observed device identity."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from netops_core import platforms, tested
from netops_core.profiles import Profile


@dataclass(frozen=True)
class LiveBuilds:
    """Table and operation measurements supplied by the adapter."""

    builds: Mapping[tuple[str, str], tuple]
    operation_builds: Mapping[tuple[str, str, str], tuple]

    def versions(self, platform: str, table: str | None, listed) -> tuple:
        """The tested versions of an operation with the builds of its live Admin evidence (no entry is repeated)."""
        listed = tuple(listed)
        extra = self.builds.get((platform, table), ()) if table is not None else ()
        return listed + tuple(item for item in extra if item not in listed)

    def operation_versions(self, platform: str, table: str | None, operation: str | None) -> tuple:
        """The builds with live Admin evidence of one operation that its profile does not count as measured."""
        return tuple(self.operation_builds.get((platform, table, operation), ())) if table and operation else ()


def support(platform_name: str, firmware, listed, *, model=None, function: str = "this function") -> dict:
    """Use the model for matching only. Plans omit the model."""
    result = tested.support(platform_name, firmware, listed, model=model, function=function)
    return dict(result, model=None) if model is not None else result


@dataclass(frozen=True)
class ProfileOperation:
    """One fresh snapshot and its requested operation, never serialized into the plan."""

    profile: Profile
    operation: str
    firmware: str | None
    identity: platforms.DeviceIdentity
    name: str
    live: LiveBuilds
    match_model: bool

    def support(self, *, unmeasured_operation=False, unmeasured_change=False):
        # A field or key outside the measurement cannot inherit even operation-specific evidence.
        return firmware_support(
            self.profile, self.firmware, name=self.name, builds=self.live,
            unmeasured_operation=unmeasured_operation or unmeasured_change,
            model=self.identity.model if self.match_model else None,
            operation=self.operation if unmeasured_operation and not unmeasured_change else None,
        )


def profile_operation(profile: Profile, firmware, operation, *, name, builds, model=None, match_model=False):
    # Match tested.support: an unreadable observation has no version to parse.
    if not isinstance(firmware, str):
        firmware = None
    os = platforms.ADMIN_PROFILES[profile.platform]
    identity = platforms.device_identity(os, firmware, model)
    return ProfileOperation(profile, operation, firmware, identity, name, builds, match_model)


def firmware_support(profile: Profile, firmware, *, name: str, builds: LiveBuilds,
                     unmeasured_operation=False, model=None, operation=None) -> dict:
    """An unmeasured operation can only use its own live measurements."""
    function = "the Admin profile %s %r" % (profile.platform, profile.table)
    if unmeasured_operation and operation is not None and firmware:
        live = builds.operation_versions(profile.platform, profile.table, operation)
        result = support(name, firmware, live, model=model, function=function) if live else None
        if tested.is_tested(result):
            return result
    if not profile.measured and not unmeasured_operation and firmware:
        live = builds.versions(profile.platform, profile.table, ())
        result = support(name, firmware, live, model=model, function=function) if live else None
        if tested.is_tested(result):
            return result
    if not profile.measured or unmeasured_operation:
        status = tested.UNTESTED if firmware else tested.UNKNOWN
        return {"status": status, "platform": name, "device_version": firmware,
                "model": None, "tested_versions": [], "message": None}
    return support(name, firmware,
                   builds.versions(profile.platform, profile.table, profile.versions),
                   model=model, function=function)
