"""Cisco: the steps of the endpoint location that only IOS and IOS XE have (the Catalyst 9800 client and its AP port).

The role hands over the engine, whose names are read at each use, the lane, the counted reads and the verified
identities of the run, its host and the exception of an exhausted budget (`LimitReached`)."""

from __future__ import annotations


def client_reader(engine, serialized, device, verified, *, host, LimitReached):
    @serialized
    @engine._audit_device_call
    def c9800_client(auth, mac, ip):
        from . import hwifi
        from ..identity import c9800 as controller

        profile = "cisco_xe"
        if ip is not None:
            return {"ok": False, "error_code": "client_mac_required"}
        try:
            if auth.alias not in verified:
                verified[auth.alias] = (profile, engine._check_identity(auth, profile, device)[2])
            if not controller.CONTROLLER_IMAGE.search(verified[auth.alias][1]):
                return {"ok": False, "error_code": "unsupported_platform"}
        except engine._ProductIdentityError as exc:
            return {"ok": False, "error_code": exc.reason}
        except LimitReached:
            raise
        except Exception as exc:
            return {"ok": False, "error_code": engine._transport_cause(exc) or "ssh_unavailable"}

        def read(query, parameters):
            try:
                _, command, _ = engine._ssh_read_state(auth, profile, query, parameters)
            except engine.PolicyScopeError:
                return {"ok": False, "reason": "permission_denied"}
            try:
                rc, text = device(auth, profile, command)
            except LimitReached:
                raise
            except Exception as exc:
                return {"ok": False, "reason": engine._transport_cause(exc) or "ssh_unavailable"}
            text = engine._redact_output(text, auth)
            state = host.normalization.output_status(text, rc=rc, profile=profile, command=command)
            if state != "ok" or engine._cli_refused(profile, text, command=command):
                return {"ok": False, "reason": state if state != "ok" else "device_cli_error"}
            if len(text.encode()) > engine._SSH_CAPTURE_MAX_BYTES:
                return {"ok": False, "reason": "truncated"}
            return {"ok": True, "text": text, "content_sha256": engine.digest_text(text)}

        clients = hwifi.triage_wifi__c9800_read(read, "c9800_clients")
        sources = [clients["source"]] if "source" in clients else []
        if not clients["complete"]:
            return {"ok": False, "failed_step": "c9800_clients", "sources": sources,
                    "error_code": clients.get("reason", "incomplete")}
        station = next((row for row in clients["records"] if row["mac"] == mac), None)
        if station is None:
            return {"ok": True, "records": [], "sources": sources}
        detail = hwifi.triage_wifi__c9800_read(read, "c9800_client_detail", {"mac": mac})
        aps = hwifi.triage_wifi__c9800_read(read, "c9800_aps")
        sources.extend(item["source"] for item in (detail, aps) if "source" in item)
        client = next((row for row in detail["records"] if row["mac"] == mac), {})
        missing = [{"step": query, "reason": item.get("reason", "incomplete")}
                   for query, item in (("c9800_client_detail", detail), ("c9800_aps", aps)) if not item["complete"]]
        same_ap = client.get("ap_name", station["ap_name"]) == station["ap_name"]
        if not same_ap:
            missing.append({"step": "c9800_client_detail", "reason": "association_changed"})
        ap = hwifi.wifi_parse__c9800_ap({**station, **client}, aps["records"]) if same_ap and aps["complete"] else None
        vlan = client.get("vlan", "")
        return {"ok": True, "sources": sources, "missing": missing,
                "records": [{"mac": mac, "ip": client.get("ip"), "wlan": client.get("wlan"),
                             "vlan_id": int(vlan) if vlan.isdecimal() else None,
                             "channel": client.get("channel"), "radio": client.get("slot"),
                             "locally_switched": client.get("data_switching") == "Local",
                             "ap": {"mac": ap["ethernet_mac"], "name": ap["name"], "ip": ap.get("ip"),
                                    "role": ap["state"]} if ap else None}]}

    return c9800_client


def port_reader(engine, auths, locate_endpoint_read, *, host, LimitReached):
    def c9800_port(edge):
        from . import hport

        alias, port = edge["vantage"], edge["port"]
        target = next((auth for auth in auths if auth.alias == alias), None)
        if target is None or target.ssh_platform not in {"cisco_ios", "cisco_xe"}:
            return {"ap_port_diagnostics": {"status": "unsupported", "complete": False}}
        profile = target.ssh_platform
        diagnostics = {}
        for table in ("cdp_neighbor", "poe_port", "interface_errors"):
            try:
                if table == "interface_errors":
                    bounded = hport.port_errors__bounded_queries(profile, port, target.enabled_queries,
                                                                 target.read_inventory)
                    if not bounded:
                        raise engine.PolicyScopeError("no enabled per-port counter read")
                    observed = hport.port_errors__read(target, port, locate_endpoint_read)
                    selected = observed["records"]
                else:
                    query, params, _ = host.tables.request(profile, table, interface=port,
                                                             device_types=target.device_types)
                    if query is None:
                        diagnostics[table] = {"status": "unsupported", "complete": False}
                        continue
                    observed = locate_endpoint_read(target, profile, query, table, params)
                    field = "local_port" if table == "cdp_neighbor" else "port"
                    selected = [row for row in observed["records"] if row.get(field) == host.tables.port(port)]
                complete = observed["coverage"]["complete"] and len(selected) == len(observed["records"])
                if table != "cdp_neighbor":
                    complete = complete and bool(selected)
                status = observed["status"]
                diagnostics[table] = {"status": "incomplete" if not complete and status == "ok" else status,
                                      "complete": complete, "records": selected, "sources": observed["sources"]}
            except (engine.PolicyScopeError, ValueError):
                diagnostics[table] = {"status": "permission_denied", "complete": False}
            except LimitReached as exc:
                diagnostics[table] = {"status": str(exc), "complete": False}
        return diagnostics

    return c9800_port
