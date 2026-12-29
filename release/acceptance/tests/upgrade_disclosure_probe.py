"""Replay anonymized Helper captures through today's standard and strict redaction."""
from pathlib import Path
import sys

from netops_core.disclosure_strict import project
from netops_core.plugins.ar.read.hcfg import EosStreamRedactor
from netops_core.plugins.cs.read.config_cisco_ios import StreamRedactor as IosStreamRedactor
from netops_helper import configuration
from netops_helper.config_indented import bind_redactor

configuration._bind_config_services()  # Bind the live IOS budget without loading the network engine.
CAPTURES = {
    "cisco_ios": ("platform_baseline_r2_20261117/iosv-config_read.out", IosStreamRedactor),
    "arista_eos": ("arista_eos/eos_config_ceos_4.36.1F/running.out", bind_redactor(EosStreamRedactor)),
}


def capture(adapter, raw):
    stream = adapter((), "all")
    try:
        for i in range(0, len(raw), 7):
            stream.feed(raw[i:i + 7])
        content, _, _ = stream.finish()
    finally:
        stream.close()
    # Response redaction can otherwise hide a regression in the stream redactor.
    assert "synthetic-canary" not in text(content)
    return configuration.response_content(content, ())


def text(content):
    return content.page(0, content.total)[0]


def difference(left, right):
    builder = configuration.ContentBuilder(1024 * 1024, serialized_markers=False)
    try:
        configuration._line_diff(left, right, builder, configuration.ChangedRecords())
        return text(builder.finish())
    finally:
        builder.close()


def replay(platform, root):
    name, adapter = CAPTURES[platform]
    original = (root / name).read_bytes()
    assert original.count(b"hostname host01") == 1
    # Derived change. The location is visible in standard mode only.
    changed = original.replace(b"hostname host01", b"hostname host02\nsnmp-server location fixture-room"
                               b"\nsnmp-server community synthetic-canary RO")
    baseline = capture(adapter, original)
    assert baseline == capture(adapter, original)
    updated = capture(adapter, changed)
    standard = difference(baseline, updated)
    assert "snmp-server location fixture-room" in standard
    assert "synthetic-canary" not in text(updated) and "synthetic-canary" not in standard
    views = [project(platform, "config", text(item)) for item in (baseline, updated)]
    assert views[0].strict_layer == views[1].strict_layer
    assert all(view.coverage == "allowlist" and not view.refused for view in views)
    strict = difference(*(configuration.strict_content(view.text) for view in views))
    assert "fixture-room" not in views[1].text and "fixture-room" not in strict
    assert "synthetic-canary" not in views[1].text and "synthetic-canary" not in strict
    for diff in (standard, strict):
        assert "-hostname host01\n+hostname host02\n" in diff


if __name__ == "__main__":
    replay(sys.argv[1], Path(sys.argv[2]))
    print("PASS")
