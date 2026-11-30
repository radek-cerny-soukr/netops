class ValidationError(Exception):
    def __init__(self, message="", *, field=None, code=None, diagnostic=None):
        super().__init__(message)
        self.diagnostic = diagnostic if diagnostic is not None else ((field, code) if field and code else None)


def unprintable_character(value: str) -> str | None:
    """Describe the first NUL or other unprintable character in a host, address or URL, or return None.

    Python's resolver truncates a host at a null byte (CVE-2026-116566), so a configured value must be refused
    before it reaches getaddrinfo, a socket or an HTTP client. Every character for which str.isprintable() is
    false is refused: NUL and the other C0 controls, DEL, C1 controls, format characters such as zero-width or
    bidirectional marks and separators other than the ASCII space.
    """
    for offset, char in enumerate(value):
        if not char.isprintable():
            kind = "a null byte" if char == "\x00" else "the control character U+%04X" % ord(char)
            return "%s at offset %d" % (kind, offset)
    return None
