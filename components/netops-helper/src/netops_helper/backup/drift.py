"""Compare complete redacted captures from the current target's private history."""
from . import ledger


_UNREADABLE_LISTED = 16


class BackupRequired(ValueError):
    pass


def _reason(newest, previous):
    if newest.redaction_version != previous.redaction_version:
        return "redaction_version_changed"
    if newest.identity[1] != previous.identity[1]:
        return "firmware_changed"
    if newest.identity[2] != previous.identity[2]:
        return "redaction_profile_changed"
    return "capture_scope_changed"


def _recent(entries):
    return [
        {"snapshot_id": item.snapshot_id, "captured_at": item.captured_at,
         "reason": _reason(entries[0], item) if index else "no_earlier_comparable_backup"}
        for index, item in enumerate(entries[:3])
    ]


def compare(auth, arguments):
    from .. import configuration, engine, registry

    requested = arguments["platform"]
    for right in ("read", "compare"):
        configuration.require(auth, requested, right)
    platform = engine._diff_platform(requested)
    base, other = arguments.get("base_snapshot"), arguments.get("other_snapshot")
    offset, limit = arguments.get("offset", 0), arguments.get("limit", 48_000)
    configuration.page_arguments(offset, limit)
    if base is None and other is None:
        if offset:
            raise ValueError("a continuation requires both snapshot IDs")
    elif not all(registry.valid_snapshot_id(item) for item in (base, other)):
        raise ValueError("both backup snapshot IDs are required")
    response = {"target": auth.alias, "platform": platform, "device_output_trust": "untrusted"}

    def incomplete(reason, **fields):
        return {**response, "ok": False, "status": "incomplete", "error_code": reason, **fields}

    admitted = []
    skipped = {}

    def admit(snapshot):
        if not snapshot.historical or snapshot.origin != "backup":
            raise BackupRequired
        configuration._baseline_safe(snapshot, auth)
        admitted.append((snapshot.started_at, snapshot.captured_at,
                         dict(snapshot.metadata).get("configuration_complete") is True))

    try:
        with configuration.capture(auth.configuration_limits, target=configuration.scope(auth, platform)):
            if base is None:
                entries, issue, unreadable = configuration.recent_backups(auth, platform)
                if issue:
                    return incomplete(issue, recent_backups=_recent(entries))
                if unreadable:
                    # Unreadable archives are never compared; the pair comes from the verified ones.
                    skipped.update(unreadable=unreadable[:_UNREADABLE_LISTED], unreadable_count=len(unreadable))
                if entries:
                    newest = entries[0]
                    for previous in entries[1:]:
                        if (previous.identity == newest.identity and previous.snapshot_id != newest.snapshot_id
                                and previous.redaction_version == newest.redaction_version):
                            base, other = previous.snapshot_id, newest.snapshot_id
                            break
                if base is None:
                    return incomplete("no_comparable_pair", recent_backups=_recent(entries), **skipped)
            text, changed, identical, metadata = configuration.compare(
                auth, base, other, platform=platform, with_metadata=True, admit=admit, disk_only=True)
            # Check the assembled lines with the same session material as config_diff.
            profile = metadata.get("base_capture", {}).get("redaction_profile")
            text = configuration.response_content(text, auth.redaction_secrets, profile=profile)
            page = configuration.payload(text, offset, limit)
    except configuration.HistoryRedactionChanged:
        return incomplete("redaction_changed")
    except configuration.RedactionVersionChanged:
        # Backups of different redaction versions are never compared (redaction-versions.md, rule 1): rebase on a
        # fresh backup.
        return incomplete("redaction_version_changed")
    except configuration.ConfigurationCaptureBusy:
        return incomplete("capture_busy", retry_after_seconds=30)
    except (configuration.ConfigurationBudgetError, configuration.DiffLimitExceeded):
        return incomplete("config_diff_limit_exceeded")
    except BackupRequired:
        return incomplete("backup_required")
    except (OSError, KeyError, ValueError, RuntimeError) as exc:
        rules = configuration._comparison_rules()
        if rules.drift_incomparable(exc, configuration.INCOMPARABLE):
            return incomplete("config_snapshot_incomparable")
        return incomplete("backup_unavailable")

    coverage_complete = not skipped and all(complete for _, _, complete in admitted)
    result = {**response, "ok": True, "status": "complete" if coverage_complete else "incomplete",
              "base_snapshot": base, "other_snapshot": other, "secrets_changed": [],
              "secret_offset": 0, "next_secret_offset": None, "secrets_changed_count": len(changed),
              **metadata, **page, **skipped,
              # Archives keep no hidden lines: equal redacted text does not prove unchanged secrets.
              "hidden_lines_compared": False}
    if coverage_complete or not identical:
        result["identical"] = identical
    if skipped:
        result["reason"] = "unreadable_backup_in_selection"
    elif not coverage_complete:
        result["reason"] = "configuration_visibility_incomplete"
    if not offset:
        # The window opens when the base backup started reading the device, not when it was stored.
        correlation = ledger.correlate(auth, admitted[0][0], admitted[1][1], base_captured_at=admitted[0][1])
        result["admin_correlation"] = correlation
        if correlation["status"] == "no_admin_operation" and text.total:
            result["findings"] = ["config_changed_outside_admin"]
    return result
