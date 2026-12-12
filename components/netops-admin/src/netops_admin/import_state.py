"""Enrollment is local to the new Admin store."""


def pending(config):
    return [(name, device.platform) for name, device in sorted(config.devices.items())]


def enrollment_option(platform):
    # --oneshot is a limited FortiSwitch scope, not full FortiOS enrollment.
    return {"linux": "--linux", "ruckus_zoneflex": "--zoneflex",
            "fabric_engine": "--fabric-engine"}.get(platform, "--probe VALUE")
