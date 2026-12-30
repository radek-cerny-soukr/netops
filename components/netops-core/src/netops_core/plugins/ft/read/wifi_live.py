"""Live FortiOS station and AP views over the caller's bounded REST reads."""

from __future__ import annotations

from typing import Any

from netops_core.host import RestServices

from . import wifi_rest


def _wifi_station_sample(services: RestServices):
    """Additional triage snapshots use only the station endpoint."""
    result = services.rest_result((("records", wifi_rest.MONITOR + "client"),))
    for row in result.get("records", []):
        row["captured_at"] = row["fetched_at"] = result["sources"][0]["fetched_at"]
    return result


def wifi_clients(services: RestServices, ssid, ap, mac, limit, offset, max_bytes, name) -> dict[str, Any]:
    services.validate(limit, offset, max_bytes)
    result = services.clients_result(ssid=ssid, ap=ap, mac=mac, name=name)
    for row in result.get("records", []):
        row.pop("ap_detail", None)
        row.pop("ap_name", None)
        serial = row.get("ap_serial")
        if serial is not None:
            row.pop("ap_id", None)
        if serial == row.get("ap") or serial is None:
            row.pop("ap_serial", None)
        if row.get("ap_id") == row.get("ap"):
            row.pop("ap_id", None)
    return services.page(result, limit=limit, offset=offset, max_bytes=max_bytes)


def wifi_aps_live(services: RestServices, summary, limit, offset, max_bytes) -> dict[str, Any]:
    services.validate(limit, offset, max_bytes)
    result = services.rest_result((("records", wifi_rest.MONITOR + "managed_ap"), ("summary", wifi_rest.MONITOR + "ap_status")))
    if result.get("ok"):
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc)
        for access in result["records"]:
            access["radio"] = [r for r in access.get("radio", []) if wifi_rest.real_radio(r)]
            for radio in access["radio"]:
                stamp = radio.get("channel_utilization_timestamp")
                radio["measurement_age_seconds"] = None
                radio["channel_utilization_age_seconds"] = max(0, int((now - datetime.fromisoformat(stamp)).total_seconds())) if stamp else None
    if summary is True and result.get("ok"):
        result["records"] = [wifi_rest.ap_overview(row) for row in result["records"]]
        result["view"] = "summary"
    return services.page(result, limit=limit, offset=offset, max_bytes=max_bytes)
