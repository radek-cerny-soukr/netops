from __future__ import annotations

from netops_admin.changeset import MAX_FILE_BYTES, run as changesets
from netops_admin.changeset.model import refuse
from netops_admin.jsontext import parse
from netops_core.inputs import InputError, read_regular


def run(runtime, args):
    command = args.changeset_command
    if command in ("preview", "apply"):
        try:
            document = parse(read_regular(args.file, MAX_FILE_BYTES))
        except (OSError, InputError, ValueError):
            raise refuse("changeset_input_invalid", "Read a changeset file of at most 64 KiB containing UTF-8 JSON") from None
        if command == "preview":
            return changesets.preview(runtime, document, issue=False)
        return changesets.apply(runtime, document, args.expect_changeset_sha256, ticket=False)
    if command == "list":
        return changesets.listing(runtime)
    if command == "status":
        found = changesets.status(runtime, args.changeset_id, steps=args.steps)
        if found is not None:
            return found
        raise refuse("changeset_not_found", "No changeset matches this ID")
    if args.preview:
        return changesets.undo_preview(runtime, args.changeset_id, args.reason, issue=False, interrupted=args.interrupted)
    return changesets.undo(runtime, args.changeset_id, args.reason, args.expect_changeset_undo_sha256, ticket=False)
