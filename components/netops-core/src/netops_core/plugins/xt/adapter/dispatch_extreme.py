"""Switch Engine and Fabric Engine part of the Admin dispatch: the adapter, prompt, save mode, kinds and answers.

The role keeps the order of its steps, the journal and the locks. It calls these functions at the place of each
condition, for every platform, and passes what it holds as parameters. The role loads this module only when an
operation asks for it.
"""

from __future__ import annotations

PLATFORM = "exos"
ACCOUNT_LIST_PLATFORMS = (PLATFORM,)
SWITCH_ENGINE_FIRMWARE = (PLATFORM,)
FABRIC_ENGINE_FIRMWARE = ("fabric_engine",)
# The platforms whose failed change also names the answer of the device.
ANSWER_PLATFORMS = (PLATFORM,)
# The platforms whose operation keeps the model that it read.
MODEL_PLATFORMS = (PLATFORM,)
# The platforms whose clear has the kind of the role.
CLEAR_PLATFORMS = (PLATFORM,)


def adapter_key(platform, table):
    """Distinguish Switch Engine policy files from configuration operations; another platform is its own key."""
    if platform == PLATFORM:
        from ..plan import exos_acl as acl

        return "exec_exos_acl" if table == acl.POLICY else "exec_exos"
    return platform


def is_policy_file(platform, table):
    """An operation of the policy file adapter (exec_exos_acl)."""
    return adapter_key(platform, table) == "exec_exos_acl"


def is_file_access(access):
    """The access of a policy file belongs to the plugin, so its snapshot raises plugin errors."""
    from . import exec_exos_acl

    return isinstance(access, exec_exos_acl.FileAccess)


def _exos_prompt_spec(*, PromptSpec, planning, **fields):
    """Keep the prompt bound to the same error reader as the Admin plan layer."""
    return PromptSpec(error=planning.cli_error, **fields)


def _exos_save_mode(plan, _adapters, *, EXOS_SAVE_MODE, EXOS_SAVED, EXOS_RUNNING_ONLY) -> str:
    exec_exos = _adapters()["exos"]

    mode = plan.get(EXOS_SAVE_MODE)
    if mode is None:
        mode = EXOS_RUNNING_ONLY if plan["table"] in exec_exos.RUNNING_ONLY else EXOS_SAVED
    if mode not in (EXOS_SAVED, EXOS_RUNNING_ONLY):
        raise ValueError("unknown Switch Engine save mode")
    return mode


def save_kinds():
    from . import exos_save

    return {PLATFORM: exos_save.KIND}


def redacted_answer(platform, answer):
    """A device answer through the dialect rules (exos_secrets.redact); of another platform unchanged."""
    if platform == PLATFORM:
        from ..plan import exos_secrets

        answer = exos_secrets.redact(answer)
    return answer


def account_transaction(record):
    """A Fabric Engine account change has no safeguard on the device; each one counts."""
    return (record.get("fabric_engine_transaction") or {}).get("mode") == "account"
