"""Session step validation, reply handling and diagnostic context."""

import re

from . import ssh
from .api import AccessError

LINE_TIMEOUT_SECONDS = 30.0
LINGER_MAX_SECONDS = 300
PASSWORD_FRAGMENT_BYTES = 4


def _line_seconds(spec, text) -> float:
    limit = getattr(spec, "seconds", None)
    return LINE_TIMEOUT_SECONDS if limit is None else float(limit(text))


def _where(frames) -> str:
    parts = [part for frame in frames for part in frame if part]
    return " (%s)" % ", ".join(parts) if parts else ""


def _without_secret(data: bytes, secret: str) -> bytes:
    """The device answer without the secret and without any part of it of PASSWORD_FRAGMENT_BYTES or more (a device
    that repeats, cuts or wraps the typed password in an error line); each covered run becomes <redacted>."""
    value = secret.encode("utf-8")
    if not value or not data:
        return data
    size = min(len(value), PASSWORD_FRAGMENT_BYTES)
    covered = bytearray(len(data))
    for fragment in {value[index:index + size] for index in range(len(value) - size + 1)}:
        start = data.find(fragment)
        while start >= 0:
            covered[start:start + size] = b"\1" * size
            start = data.find(fragment, start + 1)
    if not any(covered):
        return data
    kept, index = bytearray(), 0
    while index < len(data):
        if covered[index]:
            while index < len(data) and covered[index]:
                index += 1
            kept += b"<redacted>"
        else:
            kept.append(data[index])
            index += 1
    return bytes(kept)


def _answer(spec, data: str, marker: str) -> str:
    rows = data.replace("\r", "").split("\n")[1:]
    found = [row.strip() for row in rows if row.strip() and spec.error("\n" + row) is not None]
    return " | ".join(found) or marker


def _login_anchor(spec) -> bytes:
    return spec.anchor.lstrip(b"\n")


def _linger_disconnect(final):
    # OpenSSH can report EPIPE when it tries to send its final disconnect on the lost connection.
    if final == "client_loop: send disconnect: Broken pipe":
        return True
    # Linger enables SSH keepalives. OpenSSH closes this session after its probes stop getting replies.
    if re.fullmatch(r"Timeout, server \S+ not responding\.", final):
        return True
    reason = ssh.reason(final)
    if reason == "the device closed the connection":
        return True
    # A bare EOF may follow arbitrary CLI output. OpenSSH's fatal errors also end the PTY,
    # but a client failure is no evidence that the peer closed the connection.
    return reason in ("", ssh.UNKNOWN_REASON) and not final.startswith((
        "ssh:", "client_loop:", "ssh_dispatch_run_fatal:", "Timeout, server ", "Read from ", "Write failed:",
    ))


def _step(step):
    if isinstance(step, str):
        return "line", step, None
    if step[0] == "raw" and len(step) == 2:
        return "raw", step[1], None
    if step[0] == "password" and len(step) == 2:
        return "password", step[1], None
    if step[0] == "ask" and len(step) == 3:
        return "ask", step[1], step[2]
    if step[0] == "linger" and len(step) == 2 and isinstance(step[1], (int, float)) and not isinstance(step[1], bool) \
            and 0 < step[1] <= LINGER_MAX_SECONDS:
        return "linger", None, step[1]
    raise AccessError("unknown session step")
