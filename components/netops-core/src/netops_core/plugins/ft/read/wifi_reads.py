"""FortiOS Wi-Fi, switch and policy-counter reads over the REST monitor (plugin part).

Faithful move of the FortiOS units of the Helper engine that sit on top of the bounded REST transport
(wifi_rest): one GET with its parsing, the assembled result of several GETs, the client, rogue AP, FortiSwitch
and policy-hit reads and the FortiOS branch of the Wi-Fi triage. Every function is pure. The role keeps its
locks, caches, audit wrapper, shared read budget and IPC and passes what it owns as arguments: `read` (one GET
with the role's budget), `rest_result` (the assembled result bound to `read`), `sanitize_object`, `now`,
`pages` (validate/page of the switch pages), `relevance` (the wifi_relevance functions), `triage` (the role's
Wi-Fi triage module) and `run_triage`. The role translates the errors it raises (ValueError) to its own.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json

from netops_core import tested
from netops_core.host import RestServices
from netops_core.plugins.ft.read import costs, wifi_rest
from netops_core.plugins.ft.read.wifi_rest import RestError

# REST failures that the legacy triage clients know by their coarse sub-code.
_LEGACY_SUBCODES = {"tls_pin_mismatch", "tls_verification_failed", "http_status", "timeout", "rate_limited",
                    "egress_denied", "invalid_response"}
_LEGACY_HTTP = {"authentication_failed", "authorization_failed", "http_server_error"}


def wifi_get(services, endpoint, budget_seconds=None, *, planned, cancelled=None, digest_text, reached=None):
    """One bounded GET of a monitor endpoint, parsed. `planned` is true inside a planned read (VLAN fields);
    `cancelled` is the planned budget's cancel check, or None; `reached` is that of `wifi_rest.get`, or None."""
    # Without a shared deadline the call is unchanged (TIMEOUT applies).
    options = {} if budget_seconds is None else {"budget_seconds": budget_seconds}
    if planned and cancelled is not None:
        options["cancelled"] = cancelled
    if reached is not None:
        options["reached"] = reached
    document = wifi_rest.get(services, endpoint, **options)
    records, unparsed = wifi_rest.parse_counted(endpoint, document, services=services, include_vlan=planned)
    firmware = {}
    if endpoint == wifi_rest.POLICY_HITS:
        version = document.get('version')
        version = version.removeprefix('v') if isinstance(version, str) else None
        support = tested.support('FortiOS', version, ('8.0.2',), function='firewall_policy_hits')
        firmware = {'firmware_support': support}
    return {"ok": True, "records": records, "endpoint": endpoint, "unparsed_rows": unparsed, **firmware,
            "content_sha256": digest_text(json.dumps(records, sort_keys=True, allow_nan=False))}


def rest_result(auth, reads, before_read=None, *, read, now, sanitize_object, egress_denied):
    """`before_read(auth, endpoint)` (optional) charges each GET actually sent to a caller's
    shared budget and returns the seconds left of its deadline; it may raise to stop.
    `read(endpoint, **options)` is one GET (`budget_seconds` only when a deadline is shared);
    `egress_denied` is the role's egress refusal class."""
    if auth.ssh_platform != "fortinet":
        raise ValueError("unsupported_platform: Wi-Fi REST supports FortiOS only")
    if not auth.fortios_rest_token:
        return {"ok": False, "error_code": "unsupported", "target": auth.alias,
                "error": "Enroll helper.fortios_rest_credential (api-token) and certificate pin or CA; see docs/fortios-wifi-rest.md"}
    result = {"ok": True, "target": auth.alias, "vantage": "FortiOS REST monitor, root VDOM",
              "device_output_trust": "untrusted", "sources": []}
    for name, endpoint in reads:
        seconds = before_read(auth, endpoint) if before_read is not None else None
        try:
            answer = (read(endpoint) if seconds is None
                      else read(endpoint, budget_seconds=seconds))
        except (ValueError, OSError, TypeError, AttributeError) as exc:
            subcode = (exc.code if isinstance(exc, RestError) else
                       "egress_denied" if isinstance(exc, egress_denied) else
                       "timeout" if isinstance(exc, TimeoutError) else "transport_error")
            # Keep the original coarse subcodes for existing triage clients;
            # error_code carries the precise diagnosis.
            legacy = (subcode if subcode in _LEGACY_SUBCODES else
                      "http_status" if subcode in _LEGACY_HTTP
                      else "transport_or_response_error")
            result.update(ok=False, error_code=subcode, error_subcode=legacy,
                          failed_step=endpoint,
                          error="Wi-Fi REST read failed; check error_code for TLS, authentication, timeout, HTTP, JSON, configuration or egress")
            if isinstance(exc, RestError) and exc.http_status is not None:
                result["http_status"] = exc.http_status
            break
        result[name] = answer["records"]
        if 'firmware_support' in answer:
            result.update(firmware_support=answer['firmware_support'])
        fetched_at = now()
        if endpoint.endswith("/managed_ap"):
            for ap_record in result[name]:
                ap_record["fetched_at"] = fetched_at
                for radio_record in ap_record.get("radio", []):
                    radio_record["fetched_at"] = fetched_at
        if answer["unparsed_rows"]:
            result["unparsed_rows"] = result.get("unparsed_rows", 0) + answer["unparsed_rows"]
        result["sources"].append({"endpoint": endpoint, "content_sha256": answer["content_sha256"],
                                  "captured_at": fetched_at, "fetched_at": fetched_at})
    return sanitize_object(result, (auth.fortios_rest_token, auth.secret))


def clients_result(auth, ssid=None, ap=None, mac=None, ip=None, name=None, before_read=None, *,
                   rest_result, sanitize_object):
    """Station list joined with the AP list and the device identities. `rest_result(auth, reads, before_read)`
    is the role's assembled read."""
    wifi_rest.checked_filters(ssid, ap, mac, name)
    MONITOR = wifi_rest.MONITOR
    result = rest_result(auth, (("records", MONITOR + "client"), ("access_points", MONITOR + "managed_ap")),
                         before_read)
    if name is not None:
        result["identity_trust"] = "client_supplied"
    if not result.get("ok"):
        # AP aliases and hostname filters cannot be resolved reliably from a
        # partial read. Fail closed rather than exposing unrelated stations.
        result["records"] = []
        result.pop("access_points", None)
        result["filters"] = {k: v for k, v in {"ssid": ssid, "ap": ap, "mac": mac,
                                              "ip": ip, "name": name}.items() if v is not None}
        return result
    identities = rest_result(auth, (("devices", wifi_rest.DEVICES),), before_read)
    result["sources"].extend(identities.get("sources", []))
    if not identities.get("ok"):
        result["identity_missing"] = {"step": "device_identity", "reason": "rest_unavailable",
                                      **{key: identities[key] for key in ("error_code", "http_status", "failed_step") if key in identities}}
    for row in result["records"]:
        wifi_rest.enrich_identity(row, identities.get("devices", []))
        row["captured_at"] = result["sources"][0]["captured_at"]
        matches = [a for a in result["access_points"] if row["ap_id"] is not None
                   and row["ap_id"] in (a.get("serial"), a.get("wtp_id"), a.get("name"))]
        if len(matches) == 1:
            row["ap_serial"] = matches[0].get("serial")
            row["ap_name"] = matches[0].get("name", row["ap_name"])
            row["ap_detail"] = matches[0]
        elif len(matches) > 1 and before_read is not None:
            # Bounded callers distinguish an ambiguous join from an unlisted AP.
            row["ap_matches"] = [{key: a.get(key) for key in ("serial", "wtp_id", "name", "local_addr")}
                                 for a in matches]
        row["ap"] = row.get("ap_name") or row.get("ap_serial") or row.get("ap_id")
        row["fetched_at"] = row["captured_at"]
        row["measurement_age_seconds"] = None
        row["measurement_age_note"] = "Source gives no RSSI/SNR measurement timestamp; fetched_at is retrieval time."
        row["rate_note"] = "Link RX/TX are negotiated PHY rates, not measured throughput; bandwidth units/interval are not specified by this source."
    result["records"] = [r for r in result["records"] if (ssid is None or r["ssid"] == ssid)
                         and (ap is None or ap in (r["ap_id"], r["ap_name"], r["ap_serial"]))
                         and (mac is None or r["mac"] == mac) and (ip is None or r["ip"] == ip)
                         and (name is None or r["hostname"].casefold() == name.casefold() and r["hostname"] != "unknown")]
    del result["access_points"]
    result["filters"] = {k: v for k, v in {"ssid": ssid, "ap": ap, "mac": mac, "name": name}.items() if v is not None}
    return sanitize_object(result, (auth.fortios_rest_token, auth.secret))


def policy_page(services: RestServices, auth, unused_only, limit, offset, max_bytes, *, run):
    return run(dict(auth=auth, unused_only=unused_only, limit=limit, offset=offset, max_bytes=max_bytes,
                    rest_result=lambda checked, reads: services.rest_result(reads), pages=services))


def switch_overview(services: RestServices, auth, *, run):
    return run(dict(auth=auth, rest_result=lambda checked, reads: services.rest_result(reads)))


def rogue_page(services: RestServices, auth, limit, min_signal, offset, max_bytes, mac, ap, full, *, run, relevance):
    return run(dict(auth=auth, limit=limit, min_signal=min_signal, offset=offset, max_bytes=max_bytes,
                    mac=mac, ap=ap, full=full, rest_result=lambda checked, reads: services.rest_result(reads),
                    pages=services, relevance=relevance))


def firewall_policy_hits(auth, unused_only=False, limit=100, offset=0, max_bytes=16_000, *, rest_result, pages):
    """RO policy counters in root VDOM; zero hits are candidates within the counter lifetime only."""
    POLICY_HITS = wifi_rest.POLICY_HITS
    if type(unused_only) is not bool:
        raise ValueError('unused_only must be boolean')
    pages.validate(limit, offset, max_bytes)
    result = rest_result(auth, (('records', POLICY_HITS),))
    if result.get('ok'):
        rows = sorted(result['records'], key=lambda row: row['policy_id'])
        incomplete = sum(row['state'] == 'incomplete' for row in rows)
        result.update(state='incomplete' if incomplete else 'ok' if rows else 'empty',
                      counts={'policies': len(rows), 'unused_candidates': sum(row['unused_candidate'] is True for row in rows),
                              'incomplete': incomplete}, unused_only=unused_only,
                      counter_note='Counters cover the device counter lifetime; reset, reboot and HA changes can affect them. '
                                   'Zero hits are candidates for investigation, not proof a policy is safe to remove. '
                                   'Only policies returned by the root VDOM monitor are included; policy 0 is implicit. '
                                   'Each page reads current counters and sorts by policy ID.')
        result['records'] = [row for row in rows if row['unused_candidate'] is True] if unused_only else rows
    return pages.page(result, limit=limit, offset=offset, max_bytes=max_bytes)


def fortiswitch_overview(auth, *, rest_result):
    """Every FortiLink-managed switch of the root VDOM from two RO REST reads; no serial is needed."""
    result = rest_result(auth, (("records", wifi_rest.SWITCH_STATUS),))
    if not result.get("ok"):
        result["records"] = []
        return result
    health = rest_result(auth, (("health", wifi_rest.SWITCH_HEALTH),))
    result["sources"].extend(health.get("sources", []))
    if not health.get("ok"):
        # The connection view stands on its own; only uptime and health stay unknown.
        result["health_missing"] = {"reason": "rest_unavailable", **{
            key: health[key] for key in ("error_code", "http_status", "failed_step") if key in health}}
    result["records"] = wifi_rest.switch_overview(result["records"], health.get("health"))
    result["counts"] = {"switches": len(result["records"]),
                        "up": sum(1 for row in result["records"] if row["status"] == "Connected"),
                        "not_connected": sum(1 for row in result["records"] if row["status"] != "Connected")}
    result["join_time_note"] = "join_time_local is the FortiGate wall clock without a time zone, as the device prints it."
    return result


def wifi_rogue(auth, limit=100, min_signal=None, offset=0, max_bytes=16_000, mac=None, ap=None, full=False, *,
               rest_result, pages, relevance):
    """Rogue and interfering APs, scoped by default to the radios that serve clients.
    `relevance` holds relevant_contexts, group_bssid, context_status, observation_signal and scoped_observation."""
    MONITOR = wifi_rest.MONITOR
    wifi_rest.checked_rogue_filters(limit, min_signal)
    wifi_rest.checked_filters(ap=ap, mac=mac)
    if type(full) is not bool:
        raise ValueError("full must be boolean")
    pages.validate(limit, offset, max_bytes)
    result = rest_result(auth, (("rogue", MONITOR + "rogue_ap"), ("interfering", MONITOR + "interfering_ap")))
    if not result.get("ok"):
        return pages.page(result, ("rogue", "interfering"), limit=limit, offset=offset, max_bytes=max_bytes)

    relevant_contexts = relevance.relevant_contexts
    group_bssid = relevance.group_bssid
    context_status = relevance.context_status
    observation_signal = relevance.observation_signal
    scoped_observation = relevance.scoped_observation

    def signal(row, name):
        return observation_signal(row, name, contexts, full)
    contexts = []
    if not full:
        context = rest_result(auth, (("clients", MONITOR + "client"), ("aps", MONITOR + "managed_ap")))
        result["sources"].extend(context.get("sources", []))
        if context.get("ok"):
            for access in context["aps"]:
                ids = (access.get("serial"), access.get("name"), access.get("wtp_id"))
                if ap is not None and ap not in ids:
                    continue
                for radio in access.get("radio", []):
                    if mac is not None and not any(c["mac"] == mac and c["ap_id"] in ids and c["radio"] == radio.get("radio_id") for c in context["clients"]):
                        continue
                    if ap is None and mac is None and not any(c["ap_id"] in ids and c["radio"] == radio.get("radio_id") for c in context["clients"]):
                        continue
                    if radio.get("oper_chan"):
                        contexts.append({"ap_id": access.get("serial"), "ap_ids": [value for value in ids if value], "band": radio.get("band"),
                                         "radio": radio.get("radio_id"), "channel": radio.get("oper_chan"), "channel_width_mhz": radio.get("channel_width_mhz")})
        result["relevance"] = {"contexts": contexts, "status": context_status(contexts),
                               "overlap": "width_unknown" if any(c.get("channel_width_mhz") is None for c in contexts) else "possible spectral overlap; neighbor width unknown means primary channel only; no DFS inference",
                               "observer_scope": "AP/radio observers with spectral overlap; otherwise controller-wide observation"}
        if not context.get("ok"):
            result["relevance"].update(status="context_read_failed", **{
                key: context[key] for key in ("error_code", "error_subcode", "failed_step", "http_status") if key in context})
    effective_signal = min_signal if min_signal is not None else None if full else -75
    result["counts"] = {}
    result["filters"] = {"limit": limit, "min_signal": effective_signal, "mac": mac, "ap": ap, "full": full}
    rogue_by_mac = {}
    for row in result["rogue"]:
        rogue_by_mac.setdefault(row.get("mac"), []).append(row)
    for name in ("rogue", "interfering"):
        rows = result[name]
        matched = []
        for row in rows:
            if not full:
                selected = [c for spectral in ([row] if name == "rogue" else rogue_by_mac.get(row.get("mac"), []))
                            for c in relevant_contexts(spectral, contexts)]
                if not selected:
                    continue
                row = scoped_observation(row, name, selected)
            strength = signal(row, name) if full else row.get("signal_strength")
            if effective_signal is None or (strength is not None and strength >= effective_signal):
                matched.append(row)
        matched.sort(key=lambda row: (-(signal(row, name) if full else row.get("signal_strength")
                                       if row.get("signal_strength") is not None else -151), str(row.get("mac", ""))))
        result[name] = group_bssid(matched, full)
        result["counts"][name] = {"total": len(rows), "matched": len(matched), "unique_bssid": len(result[name]), "returned": 0}
    return pages.page(result, ("rogue", "interfering"), limit=limit, offset=offset, max_bytes=max_bytes)


def triage_wifi_fortios(auth, mac=None, ip=None, summary=False, name=None, history_limit=100, history_offset=0, *,
                        triage, read_query, policy_scope_error, run_triage, rest_result, clients_result,
                        station_sample, remaining=None):
    """The FortiOS branch of the Wi-Fi triage; the role keeps the platform dispatch and its multi-platform refusal.
    `read_query(query, parameters)` is the role's catalogue read of this target, `run_triage(auth, run, read,
    name)` its triage runner, `clients_result(auth, mac=, ip=, name=)`, `rest_result(auth, reads)` and
    `station_sample(auth)` its bound reads. When the role supplies `remaining`, each REST reader also takes
    a before_read callback. `policy_scope_error` is the role's permission refusal."""
    if auth.ssh_platform != "fortinet":
        raise ValueError("unsupported_platform: wifi_triage supports FortiOS targets only")
    MONITOR = wifi_rest.MONITOR
    triage.validate_history(history_limit, history_offset)
    wifi_rest.checked_filters(name=name)
    if sum(v is not None for v in (mac, ip, name)) != 1 or (mac is not None and not triage.valid_mac(mac)) \
            or (ip is not None and not triage.valid_ip(ip)):
        raise ValueError("invalid_argument: exactly one of mac (lower-case aa:bb:cc:dd:ee:ff), ip (IPv4) or name (hostname) is required")

    def read(query, parameters):
        try:
            return read_query(query, parameters)
        except policy_scope_error:
            return {"ok": False, "reason": "permission_denied"}

    def before_read(checked, endpoint):
        # Keep the ordinary request (including its default timeout) when it already fits.
        seconds = remaining()
        return seconds if seconds < wifi_rest.TIMEOUT else None

    budget = (before_read,) if remaining is not None else ()

    inventory = getattr(auth, "read_inventory", {})
    port_options = ({"read_inventory": inventory}
                    if costs._wifi_port_enabled(auth.enabled_queries, inventory) else {})

    def clients():
        answer = clients_result(auth, mac=mac, ip=ip, name=name, **({"before_read": before_read} if budget else {}))
        # A non-unique join may never be used to select a switch.
        for row in answer.get("records", ()):
            if row.pop("ap_matches", None) and port_options:
                answer["ambiguous_ap"] = True
        return answer

    def events(client_mac):
        return rest_result(auth, (("events", wifi_rest.wireless_log_path(client_mac)),), *budget)

    def neighbors():
        return rest_result(auth, (("rogue", MONITOR + "rogue_ap"),
                                  ("interfering", MONITOR + "interfering_ap")), *budget)

    def run(checked):
        live = clients if auth.fortios_rest_token else None
        return triage.run(checked, lambda: datetime.now(timezone.utc), mac, ip, auth.alias, live=live,
                          name=name, event_read=events if live else None, thresholds=auth.wifi_thresholds,
                          neighbor_read=neighbors if live else None,
                          sample_live=(lambda: station_sample(auth, *budget)) if live else None,
                          enabled_queries=auth.enabled_queries, **port_options)

    result = run_triage(auth, run, read, "wifi_triage")
    if not result.get("ok"):
        if port_options and result.get("error_code") == "timeout":
            result["chain"] = {"switch_port": {"status": "unknown", "reason": "timeout"}}
            result["complete"] = False
        return result
    return triage.overview(result) if summary is True else triage.full_page(result, history_limit, history_offset)
