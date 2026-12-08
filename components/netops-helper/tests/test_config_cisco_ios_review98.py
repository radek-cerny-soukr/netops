#!/usr/bin/env python3
"""Review regressions for the standalone Cisco IOS consumer ``config_cisco_ios`` (verification).

98-N1: an indented ``banner``/``macro name`` header must not be hidden as an ordinary sub-line so
that an exact ``!`` inside its body lets the following body lines be released as allowed syntax.
Refusing such a header is the accepted safe outcome; it does not rely on ``forbidden`` values.

98-N2/N3 (redaction version 2): a crypto or key stanza is no longer an opaque record.  Its lines are ordinary
configuration lines: each is returned with only its secret values masked, an unindented ``end`` is the global
end, and only the physical line limit applies to them (``logical_record_bytes`` bounds banners and macros).

All inputs are SYNTHETIC; ``FAKE`` marks invented secret-like text that must never be released.
Nothing is mocked: the real ``StreamRedactor`` with the real shared buffers and limits is driven.
"""

from __future__ import annotations

import random
import traceback

import pytest

from netops_helper import configuration
from netops_helper.config_limits import ConfigurationLimits


def ios():
    from netops_helper import config_cisco_ios
    return config_cisco_ios


def at(data, *cuts):
    edges = [0, *sorted(set(cut for cut in cuts if 0 < cut < len(data))), len(data)]
    return [data[a:b] for a, b in zip(edges, edges[1:]) if b > a]


def splittings(data, seed=98):
    rng = random.Random(seed)
    special = [i for i, value in enumerate(data) if value in b"\r\n\t^#@\"!"]
    return {
        "single": [data],
        "every-byte": [data[i:i + 1] for i in range(len(data))],
        "before-special": at(data, *special),
        "after-special": at(data, *(i + 1 for i in special)),
        "random": at(data, *rng.sample(range(1, len(data)), min(len(data) - 1, 17))),
    }


def run(chunks, limits=None):
    redactor = ios().StreamRedactor((), "all", limits=limits)
    try:
        for chunk in chunks:
            redactor.feed(chunk)
        content, hidden, count = redactor.finish()
        return content.page(0, content.total)[0], hidden, count
    finally:
        redactor.close()


def fail(chunks, limits=None):
    redactor = ios().StreamRedactor((), "all", limits=limits)
    try:
        for chunk in chunks:
            redactor.feed(chunk)
        redactor.finish()
    except ValueError as exc:
        rendered = repr(redactor)
        with pytest.raises(configuration.ConfigurationRedactionError) as again:
            redactor.finish()
        assert again.value.reason == "stream-incomplete"
        return exc, rendered
    finally:
        redactor.close()
    pytest.fail("stream was accepted")


def assert_refused(exc, rendered, expected, *raw):
    assert isinstance(exc, configuration.ConfigurationRedactionError), type(exc)
    assert exc.reason == expected
    assert exc.__context__ is None and exc.__cause__ is None
    text = " ".join((str(exc), repr(exc), repr(exc.args), "".join(traceback.format_exception(exc)),
                     rendered))
    assert "output withheld" in str(exc)
    assert "closed" in rendered
    for value in ("FAKE", *raw):
        assert value not in text, value


def small(**values):
    base = dict(section_bytes=4096, all_bytes=1 << 20, physical_line_bytes=128,
                logical_record_bytes=512, memory_bytes=8 << 20)
    base.update(values)
    return ConfigurationLimits(**base)


# ---------------------------------------------------------------------------------------------
# 98-N1  indented banner / macro header
# ---------------------------------------------------------------------------------------------

N1_BANNER = (b"hostname R1\n!\nunknown-mode\n banner motd ^C\n!\nhostname FAKE_BANNER_BODY\n^C\n"
             b"!\nend\n")
N1_MACRO = b"hostname R1\n!\nunknown-mode\n macro name X\n!\nhostname FAKE_MACRO_BODY\n@\n!\nend\n"


@pytest.mark.parametrize("data", [
    N1_BANNER,
    N1_MACRO,
    N1_BANNER.replace(b" banner", b"\tbanner"),
    b"hostname R1\n!\ninterface Gi0/1\n banner motd #\n!\ninterface FAKE_IF\n#\n!\nend\n",
    b"hostname R1\n!\ncrypto isakmp client configuration group G\n banner ^C\n!\n"
    b"hostname FAKE_GROUP_BANNER\n^C\n!\nend\n",
], ids=["banner-unknown-stanza", "macro-unknown-stanza", "banner-tab", "banner-interface",
        "banner-crypto"])
def test_n1_indented_banner_or_macro_header_is_refused_without_fake_content(data):
    for name, chunks in splittings(data).items():
        assert b"".join(chunks) == data
        exc, rendered = fail(chunks)
        assert_refused(exc, rendered, "redaction-unverifiable", "hostname", "banner", "macro")


def test_n1_real_global_banner_and_macro_still_end_at_their_real_delimiter():
    data = (b"hostname R1\n!\nbanner motd ^C\n!\nhostname IN_BANNER\nend\n^C\n!\n"
            b"interface Gi0/1\n description After banner\n macro description desk\n!\n"
            b"macro name M\n!\nhostname IN_MACRO\n@\n!\nvlan 10\n name After_macro\n!\nend\n")
    page, hidden, count = run([data])
    assert page == data.decode()
    assert count == len(hidden) == 0


# ---------------------------------------------------------------------------------------------
# 98-N2  crypto and key stanzas are ordinary lines
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("header", [b"crypto pki certificate chain TP", b"key chain KC"],
                         ids=["crypto", "key"])
def test_n2_end_inside_a_crypto_or_key_stanza_is_the_global_end(header):
    data = header + b"\nend\nhostname AFTER\n"
    for name, chunks in splittings(data).items():
        exc, rendered = fail(chunks)
        assert_refused(exc, rendered, "redaction-unverifiable", "AFTER", "end")
    page, hidden, count = run([header + b"\nend\n\nR1#"])
    assert page == (header + b"\nend\n\nR1#").decode() and count == 0


def test_n2_key_chain_and_crypto_stanza_lines_mask_only_their_values():
    data = (b"key chain KC\n key 1\n  key-string 7 FAKEkeyNOTREAL\n  accept-lifetime 00:00:00 Jan 1 2026 infinite\n!\n"
            b"crypto isakmp policy 10\n authentication pre-share\ncrypto isakmp key FAKEpskNOTREAL address 192.0.2.9\n"
            b"crypto pki certificate chain TP\n certificate ca 01\n  30820122 0D06092A\n  \tquit\n!\n"
            b"hostname R1\n!\ninterface Gi0/2\n switchport\n!\nend\n\nR1#")
    for name, chunks in splittings(data).items():
        page, hidden, count = run(chunks)
        assert page == (data.decode().replace("FAKEkeyNOTREAL", "<REDACTED>")
                        .replace("FAKEpskNOTREAL", "<REDACTED>")), name
        assert count == len(hidden) == 2


# ---------------------------------------------------------------------------------------------
# 98-N3  only the physical line limit applies to crypto and key lines
# ---------------------------------------------------------------------------------------------

LIMITS = dict(physical_line_bytes=64, logical_record_bytes=128)
BODY = b" " + b"A" * 60 + b"\n"            # 62 bytes, fits the physical limit


@pytest.mark.parametrize("header", [b"crypto pki certificate chain TP\n", b"key chain KC\n"],
                         ids=["crypto", "key"])
def test_n3_stanza_lines_over_the_logical_limit_are_returned(header):
    data = header + BODY + BODY + BODY + b"!\nend\n"
    assert len(header + BODY * 3) > 128
    for name, chunks in splittings(data).items():
        page, hidden, count = run(chunks, limits=small(**LIMITS))
        assert page == data.decode() and count == 0, name


@pytest.mark.parametrize("header", [b"crypto pki certificate chain TP\n", b"key chain KC\n"],
                         ids=["crypto", "key"])
def test_n3_a_stanza_line_over_the_physical_limit_is_refused(header):
    data = header + b" " + b"A" * 64 + b"\n!\nend\n"
    for name, chunks in splittings(data).items():
        exc, rendered = fail(chunks, limits=small(**LIMITS))
        assert_refused(exc, rendered, "capture-limit-exceeded", "AAAA")
