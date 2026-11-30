"""Registration of the snapshot-backed client inventory."""

from .report import plan, run

TOOLS = {"client_inventory": run}
PLANNERS = {"client_inventory": plan}
