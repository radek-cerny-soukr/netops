# Result handling for Admin changesets and vault-backed object removal.
ADMIN_CHANGESET_UNDO = "admin_changeset_undo"
ADMIN_CHANGESET_WRITES = frozenset({"admin_changeset_apply", ADMIN_CHANGESET_UNDO})
ADMIN_FAILED = frozenset({"rejected", "unknown", "reverted", "revert-failed"})


def tool_failed(role, name, result):
    if result.get("isError") is True:
        return True
    payload = result.get("structuredContent")
    if not isinstance(payload, dict):
        return role == "admin" and name == ADMIN_CHANGESET_UNDO
    if role == "helper":
        return payload.get("ok") is False
    if role == "admin":
        outcome = payload.get("result")
        if outcome == "unknown-operation":
            return True
        if name == "admin_status":
            return False
        if name == "admin_doctor":
            return (payload.get("local_ready") is False if payload.get("scope") == "local"
                    else payload.get("ready") is False) or outcome == "rejected"
        # a changeset whose record could not be persisted is unknown whatever its result says
        if name in ADMIN_CHANGESET_WRITES and payload.get("record_persisted") is False:
            return True
        if name == ADMIN_CHANGESET_UNDO:
            # the return of a changeset succeeds only with reverted
            return outcome != "reverted"
        if name == "admin_undo" and payload.get("kind") == "secret-remove":
            return outcome in ADMIN_FAILED or outcome == "not_removed"
        return outcome in ADMIN_FAILED
    return False
