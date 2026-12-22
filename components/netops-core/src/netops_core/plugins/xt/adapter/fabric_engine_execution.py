"""Execute a Fabric Engine domain batch on a pinned write transport."""

from __future__ import annotations

from typing import Protocol

from netops_core.session import SessionError

from ..plan import fabric_engine_accounts
from ..identity.fabric_engine_ssh import Result
from ..plan.fabric_engine_l2 import Confirmation, Plan, Refused, read_output


class ConfigTransport(Protocol):
    def run_config(self, command: str, *, confirmation: Confirmation | None) -> Result: ...

    def recover_config(self, command: str) -> Result:
        """Establish global config mode on the same pinned device before sending command."""
        ...


def execute_plan(transport: ConfigTransport,
                 plan: Plan | fabric_engine_accounts.AccountPlan | fabric_engine_accounts.SnmpUserPlan,
                 *, undo: bool = False, credentials=None) -> None:
    """Run one direction of an approved plan, including mandatory recovery."""
    interactive = getattr(transport, "run_interactive_config", None)
    if not isinstance(plan, (Plan, fabric_engine_accounts.AccountPlan, fabric_engine_accounts.SnmpUserPlan)):
        raise Refused("fabric_engine_g7_required")
    if isinstance(plan, Plan) and plan.requires_g7 and plan.prompt_transition is None:
        raise Refused("fabric_engine_g7_required")
    requires_g7 = not isinstance(plan, Plan) or plan.requires_g7 or plan.prompt_transition is not None
    if requires_g7 and not callable(interactive):
        raise Refused("fabric_engine_g7_required")
    if not isinstance(plan, Plan) and not undo and credentials is None:
        raise Refused("fabric_engine_credentials_unavailable")
    commands = plan.inverse if undo else plan.commands
    confirmation = getattr(plan, "confirmation", None)
    recovery = getattr(plan, "recovery_command", None)
    table = getattr(plan, "table", None)
    completed = False
    failure = None
    try:
        try:
            for command in commands:
                approval = confirmation if confirmation and confirmation.command == command else None
                if requires_g7:
                    result = interactive(command, plan, undo=undo, credentials=credentials, confirmation=approval)
                elif recovery and command == recovery and table == "virtual-ist":
                    result = transport.recover_config(command)
                else:
                    result = transport.run_config(command, confirmation=approval)
                read_output(result, "fabric_engine_command_failed")
            completed = True
        finally:
            needs_recovery = (not completed or commands[-1:] != (recovery,))
            if recovery and table == "isis":
                # Only a failed attempt to disable an already enabled instance needs recovery.
                needs_recovery = not completed and commands[:1] != (recovery,)
            if recovery and needs_recovery:
                try:
                    result = transport.recover_config(recovery)
                    read_output(result, "fabric_engine_recovery_failed")
                except SessionError:
                    raise Refused("fabric_engine_recovery_failed") from None
    except (Refused, SessionError) as exc:
        failure = exc
        raise
    finally:
        finish = getattr(transport, "finish_config", None)
        if callable(finish):
            try:
                finish()
            except SessionError:
                if failure is None:
                    raise
