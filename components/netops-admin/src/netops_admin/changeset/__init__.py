"""Admin changeset registration and entry points.

A changeset runs 2 to 8 ordinary profile requests (steps, one per device) in order; it is not atomic. The first step
that does not end cleanly confirmed stops it and the steps already applied stay; Admin returns nothing by itself,
the return of the applied steps runs only on request after its own preview is approved.

This package defines the names, reason codes, limits and contract for the MCP tools and the
``netops-admin changeset`` command. The ``run`` and ``cli`` modules provide the implementation. Until both exist with the entry points of ENTRY_POINTS, ``implementation()`` is
None and nothing is published: the four MCP tools, the ``changeset_id`` argument of ``admin_status`` and the operator
command are absent.
A module that exists without its entry points is an error of the build, never a silent fallback.

Each entry point raises Rejected with reason codes for refusals before an operation. Otherwise it
returns a JSON-safe dictionary.

The changeset validates operator prose for the request shape. Only the operational input is bound to approval.

run.preview(runtime, document, *, issue) -> dict
    document = {changeset_id, reason, user_request, steps[]}; result ready or rejected, changeset_sha256, steps[]
    (with index and request_id), doctor_local[], budget, not_atomic, order_note; issue=True (MCP) writes the ticket.
run.apply(runtime, document, expected_changeset_sha256, *, ticket) -> dict
    result, steps[], stopped_at, stop_reason, next_action, record_persisted; ticket=True (MCP) consumes the ticket.
run.undo_preview(runtime, changeset_id, reason, *, issue, interrupted=False) -> dict
    changeset_undo_sha256, steps[], manual_steps[]; interrupted only from the operator command.
run.undo(runtime, changeset_id, reason, expected_changeset_undo_sha256, *, ticket) -> dict
    as apply, plus manual_steps[]; result reverted, revert-failed, rejected or unknown.
run.status(runtime, changeset_id, *, steps) -> dict | None
    the record with its derived state; None when no changeset has this ID (changeset_not_found).
run.listing(runtime) -> dict
    the changesets of the state directory.
cli.run(runtime, args) -> dict
    the operator subcommand args.changeset_command (preview, apply, status, undo, list) with the arguments that
    netops_admin.cli registers; it reads FILE (at most MAX_FILE_BYTES of JSON) itself.
"""
from __future__ import annotations

import re

from netops_admin.slots import ONESHOT_ACTIONS, SECRET_KINDS

# changeset_id, its steps and the request_id of a step (<changeset_id>:<NN>)
ID_PATTERN = re.compile(r"[A-Za-z0-9._-]{5,60}")
MIN_STEPS, MAX_STEPS = 2, 8
MAX_FILE_BYTES = 64 * 1024
DOCUMENT_FIELDS = ("changeset_id", "reason", "user_request", "steps")
# a step is a request of admin_preview without the shared fields
STEP_SHARED_FIELDS = ("reason", "user_request", "request_id")


def step_request_id(changeset_id: str, index: int) -> str:
    """The request_id of step index (1-based): <changeset_id>:<NN>."""
    return "%s:%02d" % (changeset_id, index)


# the reason codes of the changeset (slots.REASON_CODES lists them with their owner)
CODES = (
    "changeset_input_invalid", "changeset_step_unsupported", "changeset_step_not_returnable", "changeset_step_foreign",
    "changeset_id_reused", "changeset_plan_changed", "changeset_preview_required", "changeset_preview_not_issued",
    "changeset_running", "changeset_not_found", "changeset_target_changed",
)
# These operations require standalone approval. One-shot actions, secret operations,
# schema transactions and FortiADC certificate imports are also excluded by kind.
STEP_UNSUPPORTED_OPS = ("save", "clear", "execute", "failover", "reboot", "checkpoint", "upgrade")
STEP_UNSUPPORTED_KINDS = ("save", "clear", "system-reboot", *ONESHOT_ACTIONS, *SECRET_KINDS, "schema-transaction",
                          "fortiadc-certificate-import")
# the undo of a step is exactly undo-<change_id>; undo-<change_id>-<n> belongs only to secret-remove
UNDO_REQUEST_ID = re.compile(r"undo-[0-9a-f]{32}")

# MCP tools; published only with the implementation (see implementation)
TOOL_NAMES = ("admin_changeset_preview", "admin_changeset_apply", "admin_changeset_undo_preview",
              "admin_changeset_undo")
# the tools whose success is reverted (gateway, src/netops/results.py)
UNDO_TOOL = "admin_changeset_undo"
# operator subcommands of netops-admin changeset; each takes --config
CLI_COMMANDS = ("preview", "apply", "status", "undo", "list")

# exit status of netops-admin changeset (netops_admin.cli: 3 rejected, 4 not confirmed, 7 unknown)
EXIT_OK, EXIT_REJECTED, EXIT_REVERT_FAILED, EXIT_UNKNOWN = 0, 3, 4, 7

# the order note of the preview; no claim of a transaction or of an automatic return
ORDER_NOTE = ("The changeset is not atomic: its steps run one by one in this order, and the first step that does not "
              "end cleanly confirmed stops it; the steps already applied stay applied. Admin returns nothing by "
              "itself: the applied steps are returned only on request, by the changeset undo after its own preview "
              "is approved.")

ENTRY_POINTS = {"run": ("preview", "apply", "undo_preview", "undo", "status", "listing"), "cli": ("run",)}


class Implementation:
    """The changeset modules: run (the entry points) and cli (the operator subcommands)."""

    def __init__(self, run, cli):
        self.run, self.cli = run, cli


def implementation():
    """The changeset modules, or None while the build holds no changeset implementation (no module run)."""
    try:
        import netops_admin.changeset.run as run
    except ModuleNotFoundError as error:
        if error.name == "netops_admin.changeset.run":
            return None
        raise
    import netops_admin.changeset.cli as cli
    modules = {"run": run, "cli": cli}
    missing = ["%s.%s" % (module, name) for module, names in ENTRY_POINTS.items() for name in names
               if not callable(getattr(modules[module], name, None))]
    if missing:
        raise ImportError("the changeset implementation lacks %s" % ", ".join(missing))
    return Implementation(run, cli)


def exit_code(command: str, document: dict) -> int:
    """Exit status 0 for ready, confirmed, reverted, status and list; 3 rejected and changeset_not_found; 4 revert-failed;
    7 unknown, a STOP and a record that could not be persisted."""
    if document.get("record_persisted") is False:
        return EXIT_UNKNOWN
    result = document.get("result")
    if result == "rejected" or "changeset_not_found" in (document.get("reason_codes") or ()):
        return EXIT_REJECTED
    if command in ("status", "list") or result in ("ready", "confirmed", "reverted"):
        return EXIT_OK
    if result == "revert-failed":
        return EXIT_REVERT_FAILED
    return EXIT_UNKNOWN
