"""Restore accepted findings without carrying over any runs or capture history."""
import json
import re

from .suppressions import FILE_VERSION, IMPORTED_FILE, SuppressionError, load
from .store import Store, StoreError, _checked_moment, _checked_text


def restore(path, baseline):
    with Store(path) as store:
        for index, row in enumerate(baseline):
            try:
                fields = {"tenant", "device", "fingerprint", "rule_id", "object_key", "accepted_at", "accepted_by", "note"}
                if not isinstance(row, dict) or set(row) - {"run_id"} != fields:
                    raise ValueError
                for field in ("tenant", "device", "rule_id", "accepted_by", "note"):
                    _checked_text(field, row[field])
                if not isinstance(row["object_key"], str) or not re.fullmatch("[0-9a-f]{64}", row["fingerprint"]):
                    raise ValueError
                _checked_moment(row["accepted_at"], "accepted_at")
                store.import_baseline(row)
            except (TypeError, ValueError, StoreError):
                raise ValueError(f"Invalid baseline[{index}]") from None


def restore_profile(directory, profile, tenant, write_private):
    restore(directory / "store.sqlite", profile.get("baseline", []))
    if profile["suppressions"]:
        path = directory / IMPORTED_FILE
        document = {"version": FILE_VERSION, "tenant": tenant, "suppressions": profile["suppressions"]}
        write_private(path, json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode())
        try:
            load(path, tenant)
        except SuppressionError:
            raise ValueError("Invalid Auditor suppressions") from None
