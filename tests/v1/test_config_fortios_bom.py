from codecs import BOM_UTF8
from hashlib import sha256
from pathlib import Path
from unittest import TestCase

from netops_core.formats import Content
from netops_core.plugins.ft.disclosure import config_fortios
from netops_core.plugins.ft.identity import fortios


def captured_global():
    # Keep the first complete section of the 60F capture, without its export headers.
    data = (Path(__file__).parent / "fixtures/fortios_60f_7_6_8_show.conf").read_bytes()
    start = data.index(b"config system global")
    return data[start:data.index(b"\nend", start) + 4] + b"\n"


class FortiOSBom(TestCase):
    def test_plugin_visibility(self):
        def assess(data):
            content = Content([data], len(data), sha256(data).hexdigest())
            return config_fortios.assess(content, "observer", {"visibility_limitations": []})

        raw = captured_global()
        expected = assess(raw)
        self.assertEqual(expected["visibility_limitations"], ["account-rights-not-verified"])
        self.assertEqual(assess(BOM_UTF8 + raw), expected)

    def test_plugin_parser(self):
        text = captured_global().decode()
        expected = fortios.parse(text)
        self.assertEqual(expected.section("system global").line, 1)
        self.assertTrue(fortios.parse("\ufeff" + text) == expected)

    def test_only_one_leading_mark_is_removed(self):
        text = captured_global().decode()
        with self.assertRaisesRegex(fortios.ParseError, "end outside of a block"):
            fortios.parse("\ufeff\ufeff" + text)
        tree = fortios.parse('config system global\n set hostname "a\ufeffb"\nend\n')
        self.assertEqual(tree.section("system global").value("hostname"), "a\ufeffb")

    def test_unclosed_block(self):
        text = captured_global().decode().rsplit("\nend", 1)[0]
        with self.assertRaisesRegex(fortios.TruncatedError, "unterminated block opened at line 1$"):
            fortios.parse("\ufeff" + text)
