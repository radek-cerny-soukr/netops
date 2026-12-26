"""FortiOS and FortiADC in an SSH read page of the Helper: the page steps.

The step functions take the state `p` of the read at the fixed points of the page. `engine` is the Helper engine; its
names are read from it at each use."""

from __future__ import annotations

from functools import partial

from netops_core.pages import page_text as _page_text


def query_flags(engine, p):
    if p.fortinet:
        p.queries = engine.plugin_host.capability("ssh_page.queries", p.normalized)


def prepare(engine, p):
    if p.normalized == "fortinet":
        p.holder.update(engine._ft_call("ssh_page.capture_flags", p.auth, p.normalized, query=p.query))


def after_command(engine, p):
    if p.normalized == 'fortinet' and p.query == p.queries.interface_list and p.output.strip() and (
            engine.normalization.output_status(p.output, rc=p.rc, profile=p.normalized, command=p.command) == 'ok'):
        with engine._scope_capture():
            p.output += engine._fortigate_interface_samples(p.auth)


def firmware(engine, p):
    if p.fortinet:
        p.labels = engine._ft_call("ssh_page.labels", p.auth, p.normalized, query=p.query,
                                   identity=p.holder.get("device_identity"), scope=p.holder.get("scope"),
                                   index=p.holder.get("index"))


def vendor_text(engine, p, redact_log_secrets, strip_terminal_controls):
    if p.fortinet:
        # FEX is structured only. Never let a raw capture reach the parser or page cache.
        def redact_log(text):
            return redact_log_secrets(text, engine._redaction_secret_forms(p.auth))

        if p.extender:
            p.output = redact_log(strip_terminal_controls(p.output))
        p.output, fields = engine._ft_call(
            "ssh_page.page", p.auth, p.normalized, platform=p.normalized, query=p.query, text=p.output,
            identity=p.holder.get("fortios_form_identity"), scope=p.holder.get("scope"), index=p.holder.get("index"),
            extras=p.holder.get("extras", ()), unexpected_stderr=p.holder.get("unexpected_stderr", False),
            command=p.command, rc=p.rc, parameters=p.parameters,
            requires_device_permission=p.entry.requires_device_permission if p.entry else None,
            strip_controls=strip_terminal_controls, cli_refused=engine._cli_refused,
            output_status=engine.normalization.output_status,
            redact=partial(engine._redact_output, auth=p.auth), redact_log=redact_log)
        if "ok" in fields:
            return {"target": p.auth.alias, "platform": p.normalized, "query": p.query, "transport": p.transport,
                    "rc": p.rc, **p.labels, **(_page_text("", 0, p.max_bytes) if p.extender else {}), **fields}
        p.labels.update(fields)


def masked_text(p):
    if "other_vdom_records" in p.read_scope:
        # Multi-VDOM VLAN projection: only the VLAN interfaces whose own `set vdom` names this VDOM.
        p.labels.update(data_scope="vdom", other_vdom_records=p.read_scope["other_vdom_records"])


def refusal(engine, p):
    if p.fortinet:
        failure = engine._ft_call(
            "ssh_page.refusal", p.auth, p.normalized, platform=p.normalized, query=p.query, text=p.cleaned,
            command=p.command, rc=p.rc, refused=p.refused, sequence=p.sequence, vdom_mode=p.labels.get("vdom_mode"),
            requires_device_permission=p.entry.requires_device_permission if p.entry else None,
            account_role=p.auth.account_role)
        if failure is not None:
            with engine._SSH_CACHE_LOCK:
                engine._SSH_PAGE_CACHE.pop(p.cache_key, None)
            return {"target": p.auth.alias, "platform": p.normalized, "query": p.query, "transport": p.transport,
                    "rc": p.rc, **failure, **p.labels,
                    "untrusted_device_output": _page_text(p.cleaned, 0, p.max_bytes)["untrusted_device_output"]}


def payload(engine, p):
    if p.fortinet:
        wifi = (engine._wifi_payload(p.auth, p.query, p.cleaned, p.mac_filter, p.output_filter.get("mac_literal"))
                if p.normalized == "fortinet" and p.query in engine.wifi_parse.PARSERS else None)
        p.ft_payload = engine._ft_call(
            "ssh_page.payload", p.auth, p.normalized, platform=p.normalized, query=p.query, text=p.cleaned,
            window=p.page, labels=p.labels, parameters=p.parameters, rc=p.rc,
            capture_state=engine.normalization.output_status(p.cleaned, rc=p.rc, profile=p.normalized, command=p.command),
            table_parser=engine._ft_page_parsers().get(p.query), wifi_payload=wifi)
        if "ok" in p.ft_payload:
            return {"target": p.auth.alias, "platform": p.normalized, "query": p.query, "transport": p.transport,
                    "rc": p.rc, **p.ft_payload}


def composed_read(engine, auth, platform, query, parameters, offset, max_bytes, content_sha256):
    if platform == "fortiadc" and query == "certificate_inventory":
        return engine._adc_certificate_inventory(auth, platform, query, parameters, offset, max_bytes, content_sha256)
    return None


def statistics(engine, platform, query, parameters, offset, result):
    if platform == "fortiadc" and query in ("slb_vs_overview", "slb_rs_stat"):
        result = engine.plugin_host.plugin_call("fortiadc_catalogue.ssh_statistics", "fortiadc", dict(
            platform=platform, query=query, parameters=parameters, offset=offset, result=result))
    return result
