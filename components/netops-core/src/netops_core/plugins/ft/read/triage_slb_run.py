"""FortiADC virtual-server triage over the role's authorized readers and audit services."""

from __future__ import annotations

from typing import Any


def adc_step_permitted(auth, arguments, *, check):
    return check(dict(inventory=auth.read_inventory, allow_icmp=auth.egress.allow_icmp, arguments=arguments))


def triage_slb(auth, virtual_server, vdom, *, require, now, steps_for, vantage, is_transport, transport_cause,
               transport_advice, transport_failure, status_read, cli_refused, record_status, verify_identity,
               firmware_support, converting, unsupported, bind_attempt, config_read, ssh_read, failure,
               record_config, parse_error, missing_reasons, read_chain, evaluate, permitted, support_function,
               verdict, firmware_fields) -> dict[str, Any]:
    def support_for(found, function):
        with converting():
            return firmware_support(found, function)

    if auth.ssh_platform != "fortiadc":
        raise ValueError("unsupported_platform: triage_slb requires a FortiADC target")
    inventory = auth.read_inventory
    if (not isinstance(virtual_server, str) or virtual_server not in inventory.get("adc_virtual_servers", ())
            or not isinstance(vdom, str) or vdom not in inventory.get("adc_vdoms", ())):
        raise ValueError("virtual server or vdom is outside target inventory")
    require("read")
    started = now()
    steps = steps_for("triage_slb")

    def identity_failure(code: str, reason: str, error: str) -> dict[str, Any]:
        # Like the FortiOS triages: a structured result names the code and the failed step; nothing else was read.
        return {"ok": False, "target": auth.alias, "platform": "fortiadc", "vantage": vantage("triage_slb"),
                "started_at": started, "finished_at": now(), "virtual_server": virtual_server, "vdom": vdom,
                "error_code": code, "failed_step": "system_status", "error": error,
                "missing": [{"step": "system_status", "reason": reason, "error_code": code,
                             **({"error": error} if is_transport(code) else {})}],
                "checked": [], "findings": [], "verdict": "incomplete"}

    try:
        try:
            rc, status = status_read()
        except Exception as exc:
            code = transport_cause(exc)
            if code is None:
                return identity_failure("ssh_unavailable", "ssh_unavailable",
                                        "Triage read failed; check SSH access to the target and its host key")
            return identity_failure(code, "timeout" if code == "timeout" else "transport_error",
                                    transport_advice(code))
        if rc not in (0, None) or cli_refused(status):
            return identity_failure("device_cli_error", "device_cli_error",
                                    "The identity read was refused; check the account permissions")
        record_status("system_status", status)
        try:
            found, identity = verify_identity(dict(status=status))
            # Another model or build is triaged with firmware_support "untested".
            support = support_for(found, "triage_slb")
        except unsupported:
            # Only another product kind is refused here, never a model or build.
            return identity_failure("config_platform_not_supported", "unsupported",
                                    "triage_slb requires a FortiADC target; the device reports another product")
        except Exception:
            return identity_failure("product_identity", "unparsed",
                                    "The identity of the target could not be verified; nothing else was read")
    finally:
        steps.read("system_status")
    status = None
    missing: list[dict[str, Any]] = []
    sources: dict[str, dict[str, Any]] = {}
    executed: set[str] = set()

    def miss(step: str, reason: str, detail: str | None = None) -> None:
        missing.append({"step": step, "reason": reason, **({"detail": detail} if detail else {})})

    def transport_miss(step: str, result: dict[str, Any]) -> bool:
        code = result.get("error_code")
        if not is_transport(code):
            return False
        missing.append({"step": step, "reason": "timeout" if code == "timeout" else "transport_error",
                        **transport_failure(code)})
        return True

    def config_step(step: str, section: str, parser, defaults: bool = True):
        attempt = [False]
        reset = bind_attempt(attempt)
        try:
            result = config_read(section, redaction="full", include_defaults=defaults)
            attempt[0] = True
        except Exception as exc:
            miss(step, failure(exc) if attempt[0] else "local_refusal", str(exc).split(";")[0][:120])
            return None
        finally:
            reset()
            if attempt[0]:
                steps.read(step)
        if result.get("ok") is False:
            if not transport_miss(step, result):
                miss(step, "device_cli_error")
            return None
        record_config(result.get("untrusted_device_output"))
        sources[step] = {"call": "config_read", "section": section,
                         "content_sha256": result["content_sha256"], "captured_at": now()}
        if result.get("next_offset") is not None:
            miss(step, "truncated")
            return None
        try:
            value = parser(result["untrusted_device_output"])
        except parse_error():
            miss(step, "unparsed")
            return None
        executed.add(step)
        return value

    def query_step(step: str, query: str, parameters: dict[str, str] | None, parser):
        attempt = [False]
        reset = bind_attempt(attempt)
        try:
            result = ssh_read(query, parameters, 0, 48_000)
            attempt[0] = True
        except Exception as exc:
            miss(step, failure(exc) if attempt[0] else "local_refusal")
            return None
        finally:
            reset()
            if attempt[0]:
                steps.read(step)
        if result.get("ok") is not True:
            if transport_miss(step, result):
                return None
            code = result.get("error_code")
            reasons = missing_reasons()
            miss(step, code if code in reasons else failure(result.get("error", "")),
                 code if isinstance(code, str) else None)
            return None
        sources[step] = {"call": "ssh_read", "query": query, "content_sha256": result["content_sha256"],
                         "captured_at": now()}
        if result.get("next_offset") is not None:
            miss(step, "truncated")
            return None
        if not result["untrusted_device_output"].strip():
            miss(step, "empty")
            return None
        try:
            value = parser(result["untrusted_device_output"])
        except parse_error():
            miss(step, "unparsed")
            return None
        executed.add(step)
        return value

    chain, required = read_chain(dict(
        virtual_server=virtual_server, vdom=vdom, inventory=inventory, config_step=config_step,
        query_step=query_step, miss=miss, sources=sources))
    findings, hypotheses, next_steps = evaluate(dict(chain=chain, sources=sources, target=auth.alias))
    next_steps = [step for step in next_steps if permitted(step["arguments"])]
    checked = sorted(executed)
    function = support_function(chain)
    if function != "triage_slb":
        support = support_for(found, function)
    return {
        "ok": True, "target": auth.alias, "platform": "fortiadc", "identity": identity,
        "vantage": vantage("triage_slb"), "started_at": started, "finished_at": now(),
        "virtual_server": virtual_server, "vdom": vdom, "chain": chain,
        "findings": findings, "hypotheses": hypotheses, "next_steps": next_steps,
        "missing": missing, "checked": checked,
        "verdict": verdict(findings, missing, executed, required),
        **firmware_fields(support),
    }
