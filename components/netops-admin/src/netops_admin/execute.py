from __future__ import annotations

from contextlib import contextmanager
import time

from netops_core.target_lock import target_lock, TargetBusy, TargetLockError

from netops_admin import engine, family_ruckus, plugin_host
from netops_admin.plugin_host import as_api
from netops_admin.blocking import BLOCKING_REASONS, blocks
from netops_admin.errors import BudgetExhausted, OPERATION_RUNNING, Rejected, STATE_UNREADABLE, shown
from netops_admin.execute_values import (
    ANY_STATE, CLEAR_KIND, CLEAR_RETURN, CYCLE_KINDS, DAY, EXOS_RUNNING_ONLY, EXOS_SAVED, EXOS_SAVE_MODE,
    EXPIRY_GRACE_SECONDS, EXPIRY_ONLY_REASONS, EXPIRY_POLL_SECONDS, EXPIRY_WAIT_SLACK_SECONDS, FABRIC_ENGINE_KIND,
    FABRIC_ENGINE_PAIR_KIND, FABRIC_ENGINE_RESTART_KIND, FAILURE_DETAIL_LIMIT, FIRED_DURING_CONFIRMATION,
    FIRE_AT_FORMAT, HOUR, JUNOS_FAILOVER_KIND, MAX_UNBLOCK_REASON, NO_UNDO, NO_UNDO_BOUNCE, PLAN_CHANGED, PLAN_SHA256,
    PREVIEW_NOT_ISSUED, PREVIEW_TICKET_SECONDS, READ_FLOOR_SECONDS, RECOVER_REVERT_SECONDS, RETURNED_DURING_CONFIRMATION,
    REUSED_REQUEST,
    SAVE_PREVIEW_REQUIRED, UNBLOCK_CHANGED, UNDELIVERED, UNDO_DONE, UNOBSERVED_GRACE_SECONDS, UNPROVEN_IDENTITY, UNVERIFIED_CYCLE,
)
from netops_admin.execute_journal import (
    _audit_start, _block_accounts, _budgets, _change_failure, _count_preview_rejection, _count_rejection,
    _counts_as_rejection, _deliver_notification, _error_detail, _finish, _generation, _issue_preview, _keep_model,
    _note_notification, _redeem_preview, _start_batch_step, _started_batch_steps, _step, _token_revocation,
    _undelivered, _undoing, export_state, notify_retry, refresh_delivery, status_record,
)
from netops_admin.execute_adapters import (
    _adapter, _adapter_key, _adapters, _audited_rules, _clear_kinds, _compensating, _compensating_spec,
    _exos_prompt_spec, _exos_save_mode, _expiry_wait_limit_seconds, _fire_at, _ft_adapters, _irreversible_kinds,
    _other_clear_kinds, _save_kinds, _snapshot, _spec,
)
from netops_admin.execute_wait import (
    _Deadline, _countdown, _firing_slack, _recovery_left, _restarted_end, _returned_snapshot, _returns_at_once,
    _sleep_to_end, _timer_end, _wait_for_expiry, _wait_for_proof, _watched,
)
from netops_admin.family_cisco_return import _wait_for_ios_enrollment_expiry
from netops_admin.execute_return import (
    _adopt_change_head, _discard_installation, _keeps_safeguard, _persist, _return_extreme, _revert_now, _settle_after_expiry,
)
from netops_admin.execute_compensating import _compensate, _execute_compensating
from netops_admin.execute_fabric_engine import (
    _fabric_engine_apply, _fabric_engine_audit, _fabric_engine_audit_after, _fabric_engine_pair_start,
    _fabric_engine_prepared, _fabric_engine_recovery_pending, _fabric_engine_session, _fabric_engine_status,
    _fabric_engine_undo_attempt, _fabric_engine_undo_request, _fabric_engine_write_preflight, _recover_fabric_engine,
    _require_fabric_engine_approval,
)
from netops_admin.execute_fabric_engine_ops import _recover_fabric_engine_restart, fabric_engine_restore
from netops_admin.execute_prepare import (
    _check_accounts, _clear_target, _gate, _gate_kind, _gate_support, _plan_required, _prepared, _write_preflight,
    gate_plan, gate_refused,
)
from netops_admin.execute_apply import (
    _action, _apply, _apply_counted, _check_known_plan, _check_submission_owner, _expected_plan, _known, _measured,
    _opt_in, _profile_measurement, _target, apply, read_fortios_poe,
)
from netops_admin.execute_preview import (
    _extreme, _named_impact, _preview, _preview_refusal, _refused_support, _support_model, preview,
)
from netops_admin.execute_clear import _execute_clear, _execute_save
from netops_admin.execute_change import (
    _batch_return, _batch_write, _check_account_read, _execute, _postcheck_observed, _returned, _returned_reason,
)
from netops_admin.execute_undo import (
    _preview_undo, _profile_undo, _stored_plan, _undo, _undo_original, preview_undo, undo, undo_request,
)
from netops_admin.execute_recover import (
    _recover_adc_compensation, _remove_unverified_safeguard, _unverified_safeguard, recover,
)
from netops_admin.execute_unblock import (
    _unblock_answer, _unblock_check, _unblock_device, _waived, preview_unblock, since_on_sent, unblock,
    unblock_observed,
)


class Runtime:
    def __init__(self, config, access_factory, notifier=None, sleep=time.sleep, monotonic=time.monotonic, *, require_export=True,
                 simulate_unmeasured_profiles=False, simulate_trust_check_login_failure=False):
        from netops_admin import audit
        from netops_admin.state import Store

        if type(require_export) is not bool:
            raise ValueError("require_export must be a boolean")
        if type(simulate_unmeasured_profiles) is not bool:
            raise ValueError("simulate_unmeasured_profiles must be a boolean")
        if type(simulate_trust_check_login_failure) is not bool:
            raise ValueError("simulate_trust_check_login_failure must be a boolean")
        self.require_export = require_export
        # Only tests against simulated devices set this; the CLI and the MCP server never pass it.
        self.simulate_unmeasured_profiles = simulate_unmeasured_profiles
        # Acceptance test hook: the new login of the check account after a trusthost write fails without
        # contacting the device, so the timed return of the safeguard is proved; the login before the change and the
        # verification after the return are not affected. Like the switch above it is set only by a Python harness;
        # the CLI and the MCP server never pass it.
        self.simulate_trust_check_login_failure = simulate_trust_check_login_failure
        self.config = config
        self.submitted_request_id = None
        self.undoing = False
        self.access_factory = access_factory
        self.notifier = notifier
        self.sleep = sleep
        self.monotonic = monotonic
        self.store = Store(config.state_dir)
        self.audit = audit.AuditLog(config.audit_file)
        # every FortiOS access of this runtime tags secrets with the key of its state
        self.access_factory = _keyed(access_factory, self.store)


def _keyed(factory, store):
    """The key is opened for a FortiOS and a Ruckus access only (Ruckus: the HMAC tag of the SNMPv2 communities, E23):
    a lost or damaged key stops those operations with state_unreadable and leaves the other adapters alone."""
    meta = plugin_host.exports("meta")

    if factory is None:
        return None

    def opened(device):
        access = factory(device)
        if (meta.secret_tag_key_applies(access, device)
                or family_ruckus.secret_tag_key_applies(access, device)):
            access.secret_tag_key = store.secret_tag_key()
        return access
    return opened


@contextmanager
def _target_lock(device):
    try:
        with target_lock(device.host_key_fingerprint):
            yield
    except TargetBusy as error:
        raise Rejected([str(error)], reason_codes=[OPERATION_RUNNING]) from None
    except TargetLockError as error:
        raise Rejected([str(error)], reason_codes=[STATE_UNREADABLE]) from None


def load_profiles():
    """The profile catalogue. Read at the call, as importing this module loads no write layer of a plugin."""
    from netops_admin import profiles

    return profiles.load_profiles()


def run_maintenance(runtime, device_name, action, request=None, *, expected_plan_sha256=None, change_id=None):
    from copy import copy

    # The plugin also opens the peer through the runtime during verification.
    current = copy(runtime)
    current.access_factory = plugin_host._service(runtime.access_factory)
    call = plugin_host.exports("fortios_maintenance").MaintenanceRequest(
        current, action, request, expected_plan_sha256, change_id)
    return plugin_host.plugin_call("fortios-maintenance", "fortios", call, target=device_name)
