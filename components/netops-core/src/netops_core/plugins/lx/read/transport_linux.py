"""The Linux part of the Helper transport: what the stderr of a read says about the rights of the account.

The role keeps the shared order of the read and asks this at one fixed point; `platform` is the catalogue name."""

from netops_core.transport_lanes import TRANSPORT_EXEC

from . import read_policy_linux


def note_journal_denied(platform, command, stderr, holder):
    """Mark the read scope `holder` when journalctl reported missing rights; `stderr` is the raw output."""
    if (platform == "linux" and stderr and holder is not None
            and read_policy_linux.journal_denied(command, stderr.decode("utf-8", "replace"))):
        holder["journal_denied"] = True


SSH_TRANSPORTS = {"linux": TRANSPORT_EXEC}
