"""The live Wi-Fi reads of FortiOS in the Helper: stations, access points and the station sample of the triage.

`engine` is the Helper engine, whose names are read from it at each use, and `switch_pages` the paging of its records."""

from __future__ import annotations

from typing import Any


def _wifi_station_sample(engine, auth):
    """Additional triage snapshots use only the station endpoint."""
    rules = engine.plugin_host.read_catalogue()
    result = engine._wifi_rest_result(auth, (("records", rules.monitor + "client"),))
    for row in result.get("records", []):
        row["captured_at"] = row["fetched_at"] = result["sources"][0]["fetched_at"]
    return result


def wifi_clients(engine, switch_pages, auth, ssid, ap, mac, limit, offset, max_bytes, name) -> dict[str, Any]:
    switch_pages.validate(limit, offset, max_bytes)
    result = engine._wifi_clients_result(auth, ssid, ap, mac, name=name)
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
    return switch_pages.page(result, limit=limit, offset=offset, max_bytes=max_bytes)


def wifi_aps_live(engine, switch_pages, auth, summary, limit, offset, max_bytes) -> dict[str, Any]:
    rules = engine.plugin_host.read_catalogue()
    switch_pages.validate(limit, offset, max_bytes)
    result = engine._wifi_rest_result(auth, (("records", rules.monitor + "managed_ap"), ("summary", rules.monitor + "ap_status")))
    if result.get("ok"):
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc)
        for access in result["records"]:
            access["radio"] = [r for r in access.get("radio", []) if rules.real_radio(r)]
            for radio in access["radio"]:
                stamp = radio.get("channel_utilization_timestamp")
                radio["measurement_age_seconds"] = None
                radio["channel_utilization_age_seconds"] = max(0, int((now - datetime.fromisoformat(stamp)).total_seconds())) if stamp else None
    if summary is True and result.get("ok"):
        result["records"] = [rules.ap_overview(row) for row in result["records"]]
        result["view"] = "summary"
    return switch_pages.page(result, limit=limit, offset=offset, max_bytes=max_bytes)
