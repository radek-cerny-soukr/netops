"""FortiGate telemetry. The caller owns the verified session and its clock."""

from . import fortigate_tables


def fortigate_interface_samples(read, *, clock, transport_cause, closed, output_status):
    """Sample counters around the speed read, timing each at its midpoint."""
    unavailable = False

    def sample(command):
        nonlocal unavailable
        start = clock()
        if unavailable:
            return start, ""
        try:
            rc, text = read(command)
        except Exception as exc:
            code = transport_cause(exc)
            if code is None:
                raise
            unavailable = code == "disconnected" or closed()
            rc, text = None, ""
        midpoint = (start + clock()) / 2
        if output_status(text, rc=rc, profile="fortinet", command=command) != "ok":
            text = ""
        return midpoint, text

    start, before = sample(fortigate_tables.INTERFACE_COUNTERS_COMMAND)
    _, speed = sample(fortigate_tables.INTERFACE_SPEED_COMMAND)
    end, after = sample(fortigate_tables.INTERFACE_COUNTERS_COMMAND)
    return fortigate_tables.interface_samples(end - start, before, speed, after)
