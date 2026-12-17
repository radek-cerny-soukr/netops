"""Fortinet preview records, approval requests and changeset exclusions."""

from ..adapter import fortios_maintenance, fortios_restore, meta
from . import fortios

PREVIEW_KINDS = (meta.ADC_ENC_PREVIEW, fortios.SWITCH_POE_CYCLE, fortios_maintenance.KIND, fortios_restore.KIND)
APPLY_TOOLS = {"admin_fortios_maintenance": "plan_sha256"}
STEP_UNSUPPORTED_KINDS = ("fortiadc-certificate-import",)


def preview_fields(kind: str, fields: tuple[str, ...]) -> tuple[str, ...]:
    """The encrypted scope ticket binds an encrypted tag in place of the generation."""
    return (*fields[:-1], "encrypted_tag") if kind == meta.ADC_ENC_PREVIEW else fields


def without_request_id(body: dict) -> dict:
    """The request without its request_id, also the one inside a nested request (admin_fortios_maintenance)."""
    request = {name: value for name, value in body.items() if name != "request_id"}
    if isinstance(request.get("request"), dict):
        request["request"] = {name: value for name, value in request["request"].items() if name != "request_id"}
    return request
