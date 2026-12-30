"""Optional fields in the projected Admin ledger for ExtremeXOS operations."""

EVENT_FIELDS = {
    "exos-maintenance": frozenset({"action", "status"}),
    "exos-restore": frozenset({"action", "status"}),
}
