"""The Helper tools that report progress, named once by the kind of progress they report.

The gateway and the gateway worker cannot import a role, and the Helper cannot read the gateway, so the names live
here. The Helper checks its own plans against them when it loads (netops_helper.progress).
"""

from __future__ import annotations

# A single-target triage reports one step per device read of its fixed plan.
TRIAGE_PROGRESS = frozenset({"triage_health", "triage_routing", "triage_vpn", "triage_slb"})
# A multi-target read reports progress per processed target or device read.
TARGET_PROGRESS = frozenset({"network_overview", "history_capture", "topology"})
# Calls that a client may follow as a stream of notifications/progress events (gateway and worker).
PROGRESS_TOOLS = TRIAGE_PROGRESS | TARGET_PROGRESS
