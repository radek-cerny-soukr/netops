"""The run of triage_slb: the identity of the FortiADC, the reads of one virtual server and the result.

`engine` is the Helper engine, whose names are read from it at each use, and `configuration` its configuration module.
The parsers, the read chain and the rules are in triage_slb and triage_slb_chain."""

from __future__ import annotations

from typing import Any


def triage_slb(engine, configuration, auth, virtual_server, vdom) -> dict[str, Any]:
    if auth.ssh_platform != "fortiadc":
        raise ValueError("unsupported_platform: triage_slb requires a FortiADC target")
    inventory = auth.read_inventory
    if (not isinstance(virtual_server, str) or virtual_server not in inventory.get("adc_virtual_servers", ())
            or not isinstance(vdom, str) or vdom not in inventory.get("adc_vdoms", ())):
        raise ValueError("virtual server or vdom is outside target inventory")
    configuration.require(auth, "fortiadc", "read")
    started = engine._triage_now()
    steps = engine.progress.Steps("triage_slb")

    def identity_failure(code: str, reason: str, error: str) -> dict[str, Any]:
        # Like the FortiOS triages: a structured result names the code and the failed step; nothing else was read.
        return {"ok": False, "target": auth.alias, "platform": "fortiadc", "vantage": engine._triage_vantage(auth, "triage_slb"),
                "started_at": started, "finished_at": engine._triage_now(), "virtual_server": virtual_server, "vdom": vdom,
                "error_code": code, "failed_step": "system_status", "error": error,
                "missing": [{"step": "system_status", "reason": reason, "error_code": code,
                             **({"error": error} if code in engine._TRANSPORT_ERROR_CODES else {})}],
                "checked": [], "findings": [], "verdict": "incomplete"}

    try:
        try:
            rc, status = engine.read_from_device(auth, "fortiadc", engine._IDENTITY_COMMAND)
        except Exception as exc:
            code = engine._transport_cause(exc)
            if code is None:
                return identity_failure("ssh_unavailable", "ssh_unavailable",
                                        "Triage read failed; check SSH access to the target and its host key")
            return identity_failure(code, "timeout" if code == "timeout" else "transport_error",
                                    engine._TRANSPORT_ADVICE[code])
        if rc not in (0, None) or engine._cli_refused("fortiadc", status):
            return identity_failure("device_cli_error", "device_cli_error",
                                    "The identity read was refused; check the account permissions")
        engine.derived_visibility.record("fortiadc", "system_status", status)
        try:
            found, identity = engine.plugin_host.plugin_call("config.verify_identity", "fortiadc", dict(status=status))
            # Another model or build is triaged with firmware_support "untested".
            with engine.plugin_host.converting():
                support = engine.plugin_host.read_catalogue().adc_firmware_support(found, "triage_slb")
        except configuration.UnsupportedConfigurationFirmware:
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
        if code not in engine._TRANSPORT_ERROR_CODES:
            return False
        missing.append({"step": step, "reason": "timeout" if code == "timeout" else "transport_error",
                        **engine._transport_failure(code, auth)})
        return True

    def config_step(step: str, section: str, parser, defaults: bool = True):
        attempt = [False]
        token = engine._TRIAGE_READ_ATTEMPT.set(attempt)
        try:
            result = engine.config_read(auth, "fortiadc", section, redaction="full", include_defaults=defaults)
            attempt[0] = True
        except Exception as exc:
            miss(step, engine._triage_failure(exc) if attempt[0] else "local_refusal", str(exc).split(";")[0][:120])
            return None
        finally:
            engine._TRIAGE_READ_ATTEMPT.reset(token)
            if attempt[0]:
                steps.read(step)
        if result.get("ok") is False:
            if not transport_miss(step, result):
                miss(step, "device_cli_error")
            return None
        engine.derived_visibility.record("fortiadc", None, result.get("untrusted_device_output"),
                                         kind=engine.derived_visibility.CONFIG)
        sources[step] = {"call": "config_read", "section": section,
                         "content_sha256": result["content_sha256"], "captured_at": engine._triage_now()}
        if result.get("next_offset") is not None:
            miss(step, "truncated")
            return None
        try:
            value = parser(result["untrusted_device_output"])
        except engine.plugin_host.capability("triage_slb.TriageParseError", "fortiadc"):
            miss(step, "unparsed")
            return None
        executed.add(step)
        return value

    def query_step(step: str, query: str, parameters: dict[str, str] | None, parser):
        attempt = [False]
        token = engine._TRIAGE_READ_ATTEMPT.set(attempt)
        try:
            result = engine.ssh_read(auth, "fortiadc", query, parameters, 0, 48_000)
            attempt[0] = True
        except Exception as exc:
            miss(step, engine._triage_failure(exc) if attempt[0] else "local_refusal")
            return None
        finally:
            engine._TRIAGE_READ_ATTEMPT.reset(token)
            if attempt[0]:
                steps.read(step)
        if result.get("ok") is not True:
            if transport_miss(step, result):
                return None
            code = result.get("error_code")
            reasons = engine.plugin_host.capability("triage_slb.MISSING_REASONS", "fortiadc")
            miss(step, code if code in reasons else engine._triage_failure(result.get("error", "")),
                 code if isinstance(code, str) else None)
            return None
        sources[step] = {"call": "ssh_read", "query": query, "content_sha256": result["content_sha256"],
                         "captured_at": engine._triage_now()}
        if result.get("next_offset") is not None:
            miss(step, "truncated")
            return None
        if not result["untrusted_device_output"].strip():
            miss(step, "empty")
            return None
        try:
            value = parser(result["untrusted_device_output"])
        except engine.plugin_host.capability("triage_slb.TriageParseError", "fortiadc"):
            miss(step, "unparsed")
            return None
        executed.add(step)
        return value

    chain, required = engine.plugin_host.plugin_call("triage_slb.read_chain", "fortiadc", dict(
        virtual_server=virtual_server, vdom=vdom, inventory=inventory, config_step=config_step,
        query_step=query_step, miss=miss, sources=sources))
    findings, hypotheses, next_steps = engine.plugin_host.plugin_call(
        "triage_slb", "fortiadc", dict(chain=chain, sources=sources, target=auth.alias))
    next_steps = [step for step in next_steps if engine._adc_step_permitted(auth, step["arguments"])]
    checked = sorted(executed)
    function = engine.plugin_host.capability("triage_slb.support_function", "fortiadc")(chain)
    if function != "triage_slb":
        with engine.plugin_host.converting():
            support = engine.plugin_host.read_catalogue().adc_firmware_support(found, function)
    return {
        "ok": True, "target": auth.alias, "platform": "fortiadc", "identity": identity,
        "vantage": engine._triage_vantage(auth, "triage_slb"), "started_at": started, "finished_at": engine._triage_now(),
        "virtual_server": virtual_server, "vdom": vdom, "chain": chain,
        "findings": findings, "hypotheses": hypotheses, "next_steps": next_steps,
        "missing": missing, "checked": checked,
        "verdict": engine.plugin_host.capability("triage_slb.verdict", "fortiadc")(findings, missing, executed, required),
        **engine._firmware_fields(support),
    }
