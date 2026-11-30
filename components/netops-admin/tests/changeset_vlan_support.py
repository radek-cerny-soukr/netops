"""Compose the existing measured transports behind one production changeset runtime."""
from dataclasses import replace

from enrollment_helpers import certify
from netops_admin import config, execute
from netops_admin.access import AccessError


class SwitchUnavailable:
    def __init__(self, error=AccessError):
        self.error = error

    def snapshot(self):
        raise self.error("SSH timed out before opening the session")


def lab_runtime(*targets):
    devices = {}
    fakes = {}
    for index, (single_runtime, fake) in enumerate(targets):
        device, = single_runtime.config.devices.values()
        devices[device.name] = replace(device, host_key_fingerprint="SHA256:" + chr(ord("A") + index) * 43,
                                       address=f"192.0.2.{index + 1}")
        fakes[device.name] = fake

    now = 0

    def advance(seconds):
        nonlocal now
        now += seconds
        for fake in fakes.values():
            if hasattr(fake, "advance"):
                fake.advance(seconds)

    cfg = replace(targets[0][0].config, devices=devices, mcp_undo=True,
                  limits=dict(targets[0][0].config.limits, changes_per_device_per_hour=30, changes_per_day=100),
                  notify=config.Notify("https://example.test", "/unused", 1, True))
    runtime = execute.Runtime(cfg, lambda device: fakes[device.name], notifier=lambda _: "sent", sleep=advance,
                              monotonic=lambda: now, require_export=False)
    for name, fake in fakes.items():
        certify(runtime, fake, name)
    return runtime, fakes


def step(device, table, op, key, changes, impact=None):
    result = dict(device=device, table=table, op=op, key=key, changes=changes)
    if impact is not None:
        result["endpoint_impact"] = impact
    return result


def batch(device, *items):
    return step(device, "batch", "update", "batch", [{k: v for k, v in item.items() if k != "device"} for item in items])


def document(identifier, *steps):
    return dict(changeset_id=identifier, reason="Isolated VLAN changeset",
                user_request="Apply the lab VLAN change and verify its return", steps=list(steps))


def event(record, name):
    return any(item["step"] == name for item in record["steps"])
