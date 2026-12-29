"""Cisco decisions at the individual gates of Admin preparation and preview."""

from __future__ import annotations

from dataclasses import dataclass
from types import ModuleType

from netops_core.domain import Role
from netops_core.host import current_host


@dataclass(frozen=True, slots=True, repr=False)
class _Preflight:
    runtime: object
    device: object
    ios_enrolling: bool

    def blocked(self, blocked):
        from . import family_cisco_prepare

        change_id = family_cisco_prepare.blocking_change(self.ios_enrolling, blocked)
        if change_id:
            family_cisco_prepare._refuse_stale_ios_enrollment(
                self.runtime, self.device, (self.runtime.store.operation(change_id),))

    def running(self, running):
        from . import family_cisco_prepare

        family_cisco_prepare.refuse_running_enrollment(self.ios_enrolling, self.runtime, self.device, running)


def execute_prepare___write_preflight(runtime, device, changes=1, *, ios_enrolling=False):
    return _Preflight(runtime, device, ios_enrolling)


def execute_prepare___check_accounts(runtime, adapter, access, device, text, *, preview=False, enrolling=False):
    # The host owns the shared observation, including the switch inventory. The role enforces its baseline.
    return current_host(Role.ADMIN).admin_accounts.observe(runtime, adapter, access, device, text)


@dataclass(frozen=True, slots=True, repr=False)
class _Targets:
    platform: str
    request: object

    def capture(self):
        from . import family_cisco_prepare

        return family_cisco_prepare.capture_target(self.platform, self.request)

    def refresh(self):
        from . import family_cisco_prepare

        return family_cisco_prepare.refresh_target(self.platform, self.request)

    def clear(self):
        from . import family_cisco_prepare

        return family_cisco_prepare.clear_target(self.platform, self.request)


def execute_prepare___clear_target(platform, request):
    return _Targets(platform, request)


def execute_prepare___plan_required(device, request, expected_plan, *, undo=False, enrolling=False) -> None:
    from . import family_cisco_prepare

    return family_cisco_prepare.preview_reason(device.platform, request.table)


@dataclass(frozen=True, slots=True, repr=False)
class _Preparation:
    prepare: ModuleType
    adapter: object
    device: object
    request: object
    enrolling: bool
    changeset: bool
    action: object

    def facts(self, *, transaction, batch, saving):
        return self.prepare.facts(self.adapter, self.device, self.request,
                                  transaction=transaction, batch=batch, saving=saving)

    def reject_user_update(self):
        from ..plan import cisco_snmp_profile

        cisco_snmp_profile.reject_user_update(self.device.platform, self.request)

    def skips_prechecks(self, clear_target):
        return self.prepare.clears_ios(self.adapter, clear_target)

    def refuse_changeset(self, facts):
        self.prepare.refuse_changeset(facts, self.changeset)

    def enrolls(self):
        return self.prepare.enrolls_ios(self.adapter, self.enrolling)

    def channel_access(self, access):
        from ..plan import iosxe_wlc_profiles

        return iosxe_wlc_profiles.channel_access(access, self.device, self.request.table, self.request.key)

    def owns(self, adapter):
        return self.prepare.owns(adapter)

    def skips_leftovers(self, facts):
        return facts.service_change

    def leftover_codes(self):
        return self.prepare.leftover_codes(self.adapter)

    def clears_runtime(self):
        return self.prepare.clears_runtime(self.adapter)

    def precheck_options(self, facts):
        return self.prepare.precheck_options(facts, self.adapter, self.device, self.request, self.action)

    def is_action(self, facts):
        return facts.action

    def refuse_snapshot(self, facts, saving, exc):
        self.prepare.refuse_snapshot(facts, saving, exc)

    def read_refusal(self, facts, exc, *, transaction, saving, clear_target):
        return self.prepare.read_refusal(facts, self.adapter, self.request, exc, transaction=transaction,
                                         saving=saving, clear_target=clear_target)

    def clear_system(self, skipped):
        return self.prepare.clear_system(skipped)

    def action_plan(self, access, before_text):
        return self.prepare.action_plan(access, self.device, self.request, before_text)

    def plans_target(self, clear_target):
        return self.prepare.plans_target(clear_target)

    def target_plan(self, access, clear_target, before_text, clear_firmware):
        return self.prepare.target_plan(access, self.device, self.request, clear_target, before_text, clear_firmware)

    def clear_plan(self, access, clear_target, before_text):
        return self.prepare.clear_plan(access, self.device, self.request, clear_target, before_text)

    def read_save_diff(self, access, before_text):
        return self.prepare.read_save_diff(self.adapter, access, self.device, before_text)

    def inventory(self, device, baseline):
        return current_host(Role.ADMIN).admin_accounts.inventory(device, baseline)

    def is_user_change(self, facts):
        return facts.snmp_user

    def user_plan(self, access, before_text, tag_key):
        return self.prepare.snmp_user_plan(access, self.device, self.request, before_text, tag_key)

    def is_identity_change(self, facts):
        return facts.identity_change

    def identity_plan(self, runtime, access, before_text, undo_plan):
        plan = self.prepare.identity_plan(runtime, access, self.device, self.request, before_text, undo_plan)
        if self.prepare.undoes_account(undo_plan):
            original = runtime.store.operation(self.request.request_id.removeprefix("undo-"))
            self.prepare.require_same_account(runtime, original, undo_plan, before_text)
        return plan

    def note_batch(self, facts, plan):
        self.prepare.note_batch(facts, plan)

    def snmp_notify(self, access):
        return self.prepare.snmp_notify(access, self.device, self.request)

    def skips_observation(self, facts):
        return facts.snmp_user or facts.action

    def require_switch_margin(self):
        self.prepare.require_switch_margin(self.adapter, self.device)

    @property
    def DIGEST_FIELDS(self):
        return self.prepare.DIGEST_FIELDS


def execute_prepare___prepared(runtime, device, adapter, request, expected_before, enrolling, stack, missing=None,
                               undo=False, expected_plan=None, undo_plan=None, ticket=None, action=None, *,
                               changeset=False, measurement=False, adc_scope=None, adc_action=None, wireless_details=None):
    from . import family_cisco_prepare

    return _Preparation(family_cisco_prepare, adapter, device, request, enrolling, changeset, action)


@dataclass(frozen=True, slots=True)
class _Preview:
    apply: ModuleType

    def is_exec_action(self, op):
        return self.apply.is_exec_action(op)

    def result(self, op):
        return "preflight-only" if self.apply.previews_only(op) else "ready"

    def shows_impact(self, plan):
        return self.apply.shows_impact(plan)


# Admin passes its actual expected_before, including its private sentinel, explicitly.
ANY_STATE = object()


def execute_preview___preview(runtime, device_name: str, request, expected_before=ANY_STATE, undo=False, action=None,
                              undo_plan=None, ticket=None, plan_out=None, *, changeset=False, allow_lab=False):
    from . import family_cisco_apply

    return _Preview(family_cisco_apply)


def prediction__snapshot_after(text, plan):
    """Table-specific predictions precede EOS, including shared account tables."""
    table = plan["table"]
    from ..plan import cisco_port_settings

    if plan["platform"] in cisco_port_settings.PLATFORMS and table in cisco_port_settings.TABLES:
        return cisco_port_settings.snapshot_after(text, plan)
    from . import cisco_identity

    if cisco_identity.supports(plan["platform"], table):
        return cisco_identity.snapshot_after(text, plan)
    return NotImplemented


def platform_snapshot_after(text, plan):
    """Platform defaults run only after EOS has had its turn."""
    if plan["platform"] == "nxos":
        from ..plan import nxos

        return nxos.snapshot_after(text, plan)
    from ..plan import ios

    if plan["platform"] in ios.PLATFORMS:
        return ios.snapshot_after(text, plan)
    return NotImplemented
