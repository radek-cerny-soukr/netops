"""Pinned engine outputs from synthetic exceptions and normalized capture data."""

import errno
import socket
from types import SimpleNamespace

import pytest

from netops_core import transport as errors
from netops_core.hostkey import HostKeyUnavailable
from netops_core.legacy_ssh import LegacySshError
from netops_core.plugins.ft.identity.transport import transport_failure
from netops_core.read.capture import chassis_page, optics_payload
from netops_core.ssh import OutputLimitError, SshError
from netops_core.transport_session import SessionError


class LegacyRequired(Exception):
    pass


@pytest.mark.parametrize("error,code,cause,status", [
    (HostKeyUnavailable("local"), "host_key_unavailable", "host_key_unavailable", "transport_error"),
    (socket.gaierror(), "dns", "dns", "transport_error"),
    (SessionError("local", code="idle_timeout"), "timeout", "timeout", "timeout"),
    (SessionError("local", code="page_limit"), "output_limit", "output_limit", "truncated"),
    (SessionError("local", code="credential_refused"), "auth", "auth", "transport_error"),
    (SessionError("local", code="disconnected", final="Permission denied"), "auth", "auth", "transport_error"),
    (TimeoutError(), "timeout", "timeout", "timeout"),
    (ConnectionRefusedError(), "connection_refused", "connection_refused", "transport_error"),
    (ValueError("local"), "transport_failure", None, "transport_error"),
    (OutputLimitError(), "output_limit", "output_limit", "truncated"),
    (SessionError("local", code="auth"), "auth", "auth", "transport_error"),
    (SshError("local", said="Permission denied: Connection reset"), "disconnected", "disconnected", "transport_error"),
    (errors.classified(ValueError(), "exit_status"), "exit_status", "exit_status", "transport_error"),
    (LegacyRequired("legacy"), "negotiation", "negotiation", "transport_error"),
    (OSError(errno.EHOSTUNREACH, "local"), "unreachable", "unreachable", "transport_error"),
])
def test_transport_diagnosis(error, code, cause, status):
    assert errors.transport_error_code(error, legacy_required=LegacyRequired) == code
    assert errors.transport_cause(error, legacy_required=LegacyRequired) == cause
    assert errors.transport_status(error, legacy_required=LegacyRequired) == status


@pytest.mark.parametrize("client,code", [
    (False, "transport_failure"),
    (True, "connection_refused"),
])
def test_legacy_profile_error_is_local(client, code):
    error = LegacySshError()
    if client:
        error.said = "Permission denied"
        error.final = "Connection refused"
    assert errors.transport_error_code(error, legacy_required=LegacyRequired) == code
    assert errors.transport_cause(error, legacy_required=LegacyRequired) is None
    assert errors.read_failure(error, None, legacy_required=LegacyRequired, failure=transport_failure,
                               safe_error=lambda exc, auth: type(exc).__name__) == {
        "error_code": "ssh_unavailable", "error": "LegacySshError"}


@pytest.mark.parametrize("latest,expected", [(False, "auth"), (True, "disconnected")])
def test_marker_order(latest, expected):
    assert errors.marked_cause("Permission denied: Connection reset", latest=latest) == expected


def test_transport_exports():
    names = {"TRANSPORT_ADVICE", "TRANSPORT_ERROR_CODES", "UNANSWERED_CAUSES", "classified", "client_verdict",
             "marked_cause", "read_failure", "transport_cause", "transport_error_code", "transport_failure",
             "transport_result", "transport_status"}
    assert "dns" in errors.UNANSWERED_CAUSES
    assert errors.TRANSPORT_ERROR_CODES == frozenset(errors.TRANSPORT_ADVICE)
    # every public name exists: a missing one would break ``from netops_core.transport import *``
    assert all(hasattr(errors, name) for name in names)
    namespace = {}
    exec("from netops_core.transport import *", namespace)
    assert set(names) <= set(namespace)


def test_legacy_wrapper_uses_final_client_verdict_even_with_cyclic_cause():
    outer = LegacyRequired("legacy")
    inner = SshError("local", said="Permission denied", final="Connection refused")
    outer.__cause__ = inner
    inner.__cause__ = outer
    assert errors.transport_cause(outer, legacy_required=LegacyRequired) == "connection_refused"


def test_read_failure():
    target = SimpleNamespace(ssh_platform="fortinet", read_inventory={"diagnostic_vdoms": ["root"]})
    options = dict(legacy_required=LegacyRequired, failure=transport_failure,
                   safe_error=lambda exc, auth: "ValueError: local")
    assert errors.read_failure(ValueError("local"), target, **options) == {
        "error_code": "ssh_unavailable", "error": "ValueError: local"}
    assert errors.read_failure(SessionError("local", code="auth"), target, **options) == {
        "error_code": "auth",
        "error": "The target refused the login (the host key was verified); check the enrolled account, "
                 "its password and a possible lockout; a per-VDOM administrator of a multi-VDOM FortiGate "
                 "must log in through an interface that belongs to its own VDOM, so check that the enrolled "
                 "address is in that VDOM"}


@pytest.mark.parametrize("code,advice", [
    ("host_key_mismatch", "The target offered an SSH host key that does not match the enrolled pin; verify the "
                          "device key out of band and re-enroll the pin only for an expected key change"),
    ("auth", "The target refused the login (the host key was verified); check the enrolled account, "
             "its password and a possible lockout"),
])
def test_fortinet_with_pin_and_no_diagnostic_vdoms(code, advice):
    target = SimpleNamespace(ssh_platform="fortinet", host_key="present", read_inventory={"diagnostic_vdoms": []})
    assert transport_failure(code, target) == {"error_code": code, "error": advice}


def test_fortiadc_advice():
    target = SimpleNamespace(ssh_platform="fortiadc")
    assert transport_failure("host_key_mismatch", target) == {
        "error_code": "host_key_mismatch",
        "error": "missing Fortinet public host key; add host_key at enrollment"}
    assert transport_failure("auth", target) == {
        "error_code": "auth",
        "error": "The target refused the login (the host key was verified); check the enrolled account, "
                 "its password and a possible lockout"}


def test_table_failure():
    def parse(profile, table, query, text, *, status):
        assert (profile, table, query, text, status) == ("fortiadc", "neighbor_l3", "ipv6_neighbors", "", "truncated")
        return {"records": [], "status": "truncated"}

    assert errors.transport_result("fortiadc", "neighbor_l3", "ipv6_neighbors", OutputLimitError(), None,
                                   legacy_required=LegacyRequired, parse=parse, failure=transport_failure) == {
        "records": [], "status": "truncated", "error_code": "output_limit",
        "error": "The output exceeded the transport limit; narrow the request"}


@pytest.mark.parametrize("state,page,records,status,complete", [
    ("ok", dict(offset=0, next_offset=None), ["A", "B"], "ok", True),
    ("ok", dict(offset=5, returned_bytes=1, next_offset=None), ["B"], "incomplete", False),
    ("truncated", dict(offset=0, next_offset=None), ["A", "B"], "truncated", False),
    ("truncated", dict(offset=5, returned_bytes=1, next_offset=None), ["B"], "truncated", False),
])
def test_chassis_record_start_uses_utf8_bytes(state, page, records, status, complete):
    def parse(text, starts):
        starts.extend([1, 3])
        return ["A", "B"], True

    assert chassis_page(parse, "Á\nx\nB", state, page) == {
        "chassis": {"complete": complete, "records": records, "status": status},
        "complete": complete, "status": status}


def test_partial_optics_capture():
    data = {"environment": {"state": "measured", "missing_fields": [], "temperatures": [
        {"component": "Fan", "value": 25.0, "unit": "C", "status": "OK",
         "reported_limits": {"min": 0.0, "normal_min": 10.0, "normal_max": 40.0, "max": 50.0}}]}}
    assert optics_payload(data, "truncated") == {
        "environment": {"state": "partial", "missing_fields": ["capture"], "temperatures": [
            {"component": "Fan", "value": 25.0, "unit": "C", "status": "OK",
             "reported_limits": {"min": 0.0, "normal_min": 10.0, "normal_max": 40.0, "max": 50.0}}]}}
