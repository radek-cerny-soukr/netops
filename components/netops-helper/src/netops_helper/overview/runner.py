"""Execute one authorization-bound page of overview reads.

The role performs the reads (transport, REST, identity) and keeps the lane of an alias; the rows, the findings, the
validation of an adapter answer, the bounds of the page and its summary are the Core's
(``netops_core.read.overview``)."""

from __future__ import annotations

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import contextmanager
from dataclasses import replace
from threading import Event, Lock
import time

from netops_core.firmware_warnings import firmware_context
from netops_core.read import overview as core
from netops_core.read.overview import Budget, read_status as _read_status, skipped as _skipped  # noqa: F401
from netops_core.read.overview import transport_result as _transport_result  # noqa: F401

from .. import derived_visibility, disclosure, engine, normalization, plugin_host, progress
from ..auth import TargetAuth, PolicyScopeError
from . import adapter
from . import model


def _fortinet():
    return plugin_host.family_layer("fortinet", "read.overview_run_fortinet")


def _extreme():
    return plugin_host.xt_layer("read.overview_run_extreme")


def _refusal(answer, reachability="unknown"):
    """The reason of an SSH answer that is not usable, and the reachability it proves; topology shares this rule."""
    reason = answer.get("reason")
    if reason == "transport_error":
        return _transport_result(answer.get("error_code"))
    if reason in {"device_cli_error", "empty", "unsupported", "ok"}:
        reason = "unparsed" if answer.get("error_code") != "ssh_unavailable" else "internal_error"
    elif reason in _fortinet().SCOPE_REFUSALS:
        reason = "policy_scope"
    return reason, reachability


def _read(auth, spec, budget, scope, *, identity=False):
    started = time.monotonic()
    reason = text = document = rc = None
    coverage = {}
    state, reachability = "ok", "unknown"
    tried = [False]
    token = engine._TRIAGE_READ_ATTEMPT.set(tried)

    def capture(target, platform, command):
        nonlocal text, reachability
        rc, text = engine.read_from_device(target, platform, command)
        reachability = "reachable"
        return rc, text

    try:
        if spec.transport == "https":
            tried[0] = True
            document = engine._overview_rest_document(auth, spec.query, budget)
            reachability = "reachable"
            if not document["results"]:
                state = "empty"
        elif auth.ssh_platform in _extreme().STRUCTURED_PLATFORMS:
            state, reason, reachability, rc, document = _extreme().read_fabric_engine(
                auth, spec, tried, identity=identity, read_state=engine._ssh_read_state,
                capture=engine._fabric_engine_capture, transport_result=_transport_result)
        elif identity:
            auth.require_tcp_port(auth.port)
            engine._ssh_read_state(auth, auth.ssh_platform, spec.query, {}, auth.read_inventory)
            verified = engine._overview_identity(auth, capture)
            identity_state = normalization.output_status(
                text, truncated=len(text.encode("utf-8")) > engine._SSH_CAPTURE_MAX_BYTES,
                profile=auth.ssh_platform,
            )
            if identity_state != "ok":
                reason = "truncated" if identity_state == "truncated" else "identity_unverified"
            else:
                _fortinet().confirm_scope(auth, text, verified, scope, call=plugin_host.plugin_call)
            if text is not None:
                text = engine._overview_redact(text, auth)
            coverage = engine._overview_redact(scope.get("scope", {}), auth)
        else:
            answer = engine._overview_ssh(auth, spec, scope)
            coverage = engine._overview_redact({
                key: answer[key] for key in ("data_scope", "vdom_mode", "vdom", "context", "interface_vdoms")
                if key in answer
            }, auth)
            state, text, rc = answer.get("status", "ok"), answer.get("text"), answer.get("rc")
            if text is not None:
                text = engine._overview_redact(text, auth)
            if "rc" in answer or answer.get("ok"):
                reachability = "reachable"
            if not answer.get("ok"):
                reason, reachability = _refusal(answer, reachability)
        budget.remaining()
    except engine._ProductIdentityError as exc:
        # A refused identity command is a permission diagnosis of the identity read; the target stays unverified.
        reason = "permission_denied" if identity and exc.reason == "identity_refused" else "identity_unverified"
        if identity and exc.reason == "privileged_user_active":
            # The device answered: another session holds its privileged CLI. The reads that follow keep this reason.
            reason, reachability = exc.reason, "reachable"
    except PolicyScopeError:
        reason = "policy_scope"
    except plugin_host.capability("wifi_rest.RestError", "fortios", services=()) as exc:
        reason = {
            "authentication_failed": "auth_failed", "authorization_failed": "permission_denied",
            "rate_limited": "rate_limited", "timeout": "timeout", "tls_pin_mismatch": "host_key_failed",
            "tls_verification_failed": "host_key_failed", "egress_denied": "policy_scope",
            "response_too_large": "truncated", "unparsed_envelope": "unparsed",
        }.get(exc.code, "rest_unavailable")
        if exc.http_status is not None or exc.code in {"unparsed_envelope", "tls_pin_mismatch",
                                                       "tls_verification_failed", "invalid_json"}:
            reachability = "reachable"
    except Exception as exc:
        reason, reachability = _transport_result(engine._transport_cause(exc))
    finally:
        engine._TRIAGE_READ_ATTEMPT.reset(token)
    if reason is not None:
        reason = reason if reason in model.REASONS else "unparsed"
        state = _read_status(reason)
        if identity or reason == "timeout":
            text = document = None
    if not tried[0] and reason:
        return _skipped(spec, reason)
    return model.ReadResult(spec, state, max(0, int(1000 * (time.monotonic() - started))),
                            model.utc_now(), reason, text, document, reachability=reachability, scope=coverage,
                            rc=rc if type(rc) is int else None, identity=scope.get("identity"))


def _run_reads(auth, overview_scope, steps, budget):
    answers = {}
    scope = {}
    optical_ports = None
    fortinet, extreme = _fortinet(), _extreme()
    with engine._overview_transport(auth, budget) as reader:
        identity = None
        lost = None
        for index, (spec, reason, retry) in enumerate(steps):
            spec, optical_ports = extreme.optical_read(overview_scope, spec, answers, optical_ports,
                                                       normalization=normalization)
            if reason is None:
                try:
                    budget.begin_read()
                except TimeoutError:
                    reason = "timeout"
            if reason is None and any(answers[key].status not in {"ok", "empty"} for key in spec.requires):
                reason = next((answers[key].reason for key in spec.requires if answers[key].reason), "unparsed")
            if reason is None and index > 0:
                if identity.reason in {"identity_unverified", "permission_denied"}:
                    reason = "identity_unverified"
                elif spec.transport == "ssh":
                    reason = identity.reason or lost or ("policy_scope" if scope.get("refused") else None)
                elif fortinet.rest_refused(scope):
                    reason = "policy_scope"
            answer = _skipped(spec, reason, retry) if reason else _read(auth, spec, budget, scope, identity=index == 0)
            if index == 0:
                identity = answer
            if fortinet.session_lost(auth.ssh_platform, spec, reader):
                lost = answer.reason or "unreachable"
            answers[spec.id] = answer
    return answers


def _assemble(auth, scope, module, steps, budget):
    attempt_start = time.monotonic()
    reads = _run_reads(auth, scope, steps, budget)
    if derived_visibility.active():
        # The strict view of the row: every answer by the class of its catalogue query; an HTTPS document has none.
        for read in reads.values():
            https = read.spec.transport == "https"
            derived_visibility.record(scope.platform, None if https else read.spec.query, read.text,
                                      kind=None if https else "", parameters=dict(read.spec.parameters))
            if read.document is not None:
                derived_visibility.record_values(scope.platform, None if https else read.spec.query, read.document,
                                                 kind=None if https else "")
    return core.assemble_row(auth.alias, scope, module, reads, attempt_start)


_LANES = {}
_LANES_LOCK = Lock()


@contextmanager
def _alias_lane(alias, deadline, cancelled):
    with _LANES_LOCK:
        lock, count = _LANES.get(alias, (Lock(), 0))
        _LANES[alias] = lock, count + 1
    acquired = False
    try:
        while not cancelled.is_set() and (remaining := deadline - time.monotonic()) > 0:
            if lock.acquire(timeout=min(0.05, remaining)):
                acquired = True
                break
        yield acquired
    finally:
        if acquired:
            lock.release()
        with _LANES_LOCK:
            _, count = _LANES[alias]
            if count == 1:
                del _LANES[alias]
            else:
                _LANES[alias] = lock, count - 1


def _target(row, auth, deadline, cancelled, secrets, strict=False):
    target, platform = row["target"], row["platform"]
    result = model.blank_device(target, platform)
    try:
        if row["reason"]:
            result["missing"] = [model.missing("device", row["reason"])]
            engine._overview_audit_skipped(engine._overview_redact(target, secrets=secrets), row["reason"])
            return result
        if auth is None or auth.ssh_platform != platform:
            raise ValueError("overview plan has no matching authorization")
        scope = model.Scope(platform, auth.enabled_queries, auth.read_inventory,
                            auth.device_types, auth.fortios_rest_token is not None)
        module = adapter(platform)
        if module is None:
            raise ValueError("overview adapter unavailable")
        steps = tuple(core.selected_steps(row, model.with_identity(scope, module.plan(scope))))
        with _alias_lane(target, deadline, cancelled) as acquired:
            target_end = min(deadline, time.monotonic() + model.TARGET_SECONDS)
            budget = Budget(target_end if acquired else time.monotonic(), cancelled)
            if not strict:
                result = engine.network_overview(auth, lambda: _assemble(auth, scope, module, steps, budget))
            else:
                with derived_visibility.collecting() as sources:
                    result = engine.network_overview(auth, lambda: _assemble(auth, scope, module, steps, budget))
                result, coverage = derived_visibility.project(result, sources)
                result["strict_coverage"] = coverage
            result.pop("ok")
            return result
    except Exception:
        result["missing"] = [model.missing("device", "internal_error")]
        return result


def run(plan, cancelled, deadline):
    rows, selection = core.check_plan(plan)
    secrets = list(plan["secrets"])
    auths = []
    for row in rows:
        context = row["context"]
        try:
            auth = TargetAuth.decode(row["target"], context) if context is not None else None
        except ValueError:
            row["reason"] = "auth_failed"
            auth = None
        auths.append(auth)
        if context is not None:
            secrets.append(context)
        if auth is not None:
            secrets.extend(auth.secrets)
    secrets = tuple(dict.fromkeys(secrets))
    # The mode of each target, decided here: the reads run in worker contexts without the call input.
    strict = {row["target"] for row in rows if disclosure.mode(row["target"]) == disclosure.STRICT}
    completed = {}
    queue = iter(zip(rows, auths, strict=True))

    def execute(row, auth):
        return _target(row, replace(auth, output_secrets=secrets) if auth else None,
                       deadline, cancelled, secrets, row["target"] in strict)

    def finish(row, result):
        completed[row["target"]] = result
        if not cancelled.is_set():
            progress.report(len(completed), len(rows), "Network overview target processed")

    if rows:
        with ThreadPoolExecutor(max_workers=model.MAX_PARALLEL, thread_name_prefix="overview") as executor:
            active = {}
            while True:
                while (len(active) < model.MAX_PARALLEL and not cancelled.is_set()
                       and time.monotonic() < deadline):
                    item = next(queue, None)
                    if item is None:
                        break
                    row, auth = item
                    active[executor.submit(firmware_context().run, execute, row, auth)] = row
                if not active:
                    break
                done, _ = wait(active, return_when=FIRST_COMPLETED)
                for future in done:
                    finish(active.pop(future), future.result())
        for row, auth in queue:
            # Record planned coverage and audit without opening a transport.
            finish(row, execute(row, auth))

    def strict_info():
        return derived_visibility.strict_fields(derived_visibility.FACTS)["strict_layer"], derived_visibility.FACTS

    return core.build_output(plan, completed, secrets, engine._overview_redact, strict, strict_info)
