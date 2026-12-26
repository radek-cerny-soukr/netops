"""The Linux decisions of the Admin recover; the role keeps the locks, the journal and their order."""

from . import linux_admin


def owns(record):
    return record.get("kind") == linux_admin.KIND


def refusal(device):
    """The result of a record whose device is no longer a Linux system; None when the transaction can be recovered."""
    if device.platform != "linux":
        return {"result": "unknown", "reason_codes": ["plan_changed"]}
    return None


def recover(runtime, device, record):
    return linux_admin.recover(runtime, device, record)
