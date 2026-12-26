"""Readiness checks over supplied observations, profiles and enrollment inputs."""
from __future__ import annotations

import hashlib
import json

from netops_core import profile_support, tested
from netops_core.api import ANSWER_UNREADABLE, AccessError, OPERATION_UNFINISHED, Rejected

OK = "ok"
MISSING = "missing"
REFUSED = "refused"
SKIPPED = "skipped"
WARNING = "warning"
UNVERIFIED = "cannot verify"
ADVISORY = (OK, WARNING, UNVERIFIED)
RIGHTS = ("write account rights", "check account rights")


class _Report:
    def __init__(self, lab_measurement=False):
        self.checks = []
        self.lab_measurement = lab_measurement

    def add(self, name, status, detail=None):
        self.checks.append({"check": name, "status": status, "detail": detail})
        return status == OK

    def attempt(self, name, action, detail=None):
        try:
            value = action()
        except Rejected as exc:
            self.add(name, REFUSED, "; ".join(exc.reasons))
            self.checks[-1]["reason_codes"] = list(exc.reason_codes)
            if exc.reason_details:
                self.checks[-1]["reason_details"] = list(exc.reason_details)
            return False, None
        except Exception as exc:
            self.add(name, REFUSED, _described(exc))
            return False, None
        self.add(name, OK, detail(value) if detail else None)
        return True, value

    def rights(self, name, decide):
        try:
            status, detail = decide()
        except Rejected as exc:
            self.add(name, UNVERIFIED, "; ".join(exc.reasons))
            self.checks[-1]["reason_codes"] = list(exc.reason_codes)
        except Exception as exc:
            self.add(name, UNVERIFIED, "the rights cannot be read: %s" % _described(exc))
        else:
            self.add(name, status, detail)

    def skip(self, *names):
        for name in names:
            self.add(name, SKIPPED, "an earlier check failed")


def _described(exc) -> str:
    return str(exc) if isinstance(exc, AccessError) else type(exc).__name__


def _local(report, state, why, *, require_export, notify):
    if state == "not-configured" and not require_export:
        report.add("operation audit configuration", OK,
                   "local Admin operation log; MCP audit is enforced by the gateway; no independent export delivery claimed")
    elif state == "not-configured":
        report.add("audit export", MISSING, "no export status file is configured")
    elif state == "blocked":
        report.add("audit export", REFUSED, why)
    else:
        report.add("audit export", OK, state if why is None else "%s; %s" % (state, why))
    if notify is None:
        report.add("notification", OK, "not configured; enroll and changes send nothing (notification not-required)")
    else:
        report.add("notification", OK, "configured; doctor sends nothing")


def _device_state(report, blocked, undelivered, running):
    if blocked is not None:
        report.add("device state", REFUSED, "blocked (%s); a person must investigate and unblock it" % blocked.get("reason"))
        report.checks[-1]["reason_codes"] = ["device_blocked"]
    elif undelivered:
        report.add("device state", REFUSED, "the notification of operation %s was not delivered" % undelivered[0])
        report.checks[-1]["reason_codes"] = ["notification_pending"]
    elif running:
        report.add("device state", REFUSED, "an unfinished operation exists; run recover first")
        report.checks[-1]["reason_codes"] = ["operation_unfinished"]
    else:
        report.add("device state", OK)


def _profiles(platform, profiles):
    return [(table, profile) for (profile_platform, table), profile in sorted(profiles.items())
            if profile_platform == platform]


def _firmware_support(platform, firmware, profiles, *, name, builds, model=None) -> dict:
    return {table: profile_support.firmware_support(profile, firmware, name=name, builds=builds, model=model)
            for table, profile in _profiles(platform, profiles)}


def _listed_support(platform, firmware, versions):
    """tested.support of an operation with its own tested versions; without any it is untested (as the plan)."""
    if not versions:
        return {"status": tested.UNTESTED, "platform": platform, "device_version": firmware, "model": None,
                "tested_versions": [], "message": None}
    return tested.support(platform, firmware, versions, function="this operation")


def _identity(observation, table, key):
    if observation is None:
        raise Rejected(["the check account does not see the built-in %s %s" % (table, key)],
                       reason_codes=[ANSWER_UNREADABLE])


def _no_leftovers(found):
    if found:
        raise Rejected(["a safeguard of an earlier operation is still installed: %s" % ", ".join(found)],
                       reason_codes=[OPERATION_UNFINISHED])


def profile_manifest(files):
    """The role supplies (file name, bytes) pairs for the profile directory."""
    return {name: hashlib.sha256(content).hexdigest() for name, content in files if name.endswith(".json")}


class OneshotProof:
    """Bind the verified scope and current enrollment inputs to a single digest."""

    def __init__(self, protocol, binding, evidence):
        self._protocol = protocol
        self._binding = binding
        self._evidence = evidence

    def __call__(self):
        payload = [self._protocol, self._binding, *self._evidence]
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
