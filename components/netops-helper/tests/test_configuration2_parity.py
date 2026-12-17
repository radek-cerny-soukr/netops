"""The real stream redactor of the role through the `redact` and `bounded_consumer` of the Core.

The one-off comparison of the units with the 1.0.23 originals (`test_new_unit_equals_the_original`, the check of the pinned
file against the original) went away with the originals, which the integrator removed from the role;
`test_configuration2_k.py` keeps the pinned results."""
from __future__ import annotations

import pytest

from netops_helper import configuration as original
from netops_core import config_stream, formats

CONFIG = ("#config-version=FGT80F-7.6.8-FW-build3719-250101:opmode=0:vdom=0:user=admin\n"
          "config system interface\n    edit \"port1\"\n        set alias \"wan\"\n        set vdom \"root\"\n"
          "    next\nend\nconfig system snmp community\n    edit 1\n        set name \"public9\"\n    next\nend\n")


@pytest.mark.parametrize("section", ["all", "system interface", "firewall policy"])
def test_real_stream_redactor_through_the_new_redact(section):
    def run(call):
        try:
            content, hidden, count = call()
            return ["value", "".join(line.decode("ascii") for line in content.lines()), len(hidden), count]
        except ValueError as error:
            return ["error", type(error).__name__, str(error)]
    new = run(lambda: config_stream.redact(CONFIG, ["public9"], section, redactor=original.StreamRedactor))
    assert new == run(lambda: original.redact(CONFIG, ["public9"], section))


def test_real_stream_redactor_through_the_new_bounded_consumer():
    def run(feed_maker, error_class, text):
        redactor = original.StreamRedactor([], "all", limits=original.ConfigurationLimits())
        feed = feed_maker(redactor.feed)
        try:
            feed(text.encode())
            redactor.finish()
            return "finished"
        except Exception as error:
            return type(error).__name__, str(error)
        finally:
            redactor.close()
    for text in (CONFIG, "garbage\n", ""):
        assert run(config_stream.bounded_consumer, None, text) == run(original.bounded_consumer, None, text)
