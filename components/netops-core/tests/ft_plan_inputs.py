"""Synthetic FortiOS inputs shared by plan tests."""
from netops_core.plugins.ft.identity.fortios import tokenize
from netops_core.plugins.ft.plan import fortios as ft
from netops_core.profiles import Attribute


class Requests:
    @staticmethod
    def group_members_text(values):
        return " ".join(ft._quoted(v) if " " in v else v for v in sorted(values))

    @staticmethod
    def list_items(attribute, value, platform):
        assert platform == "fortios"
        return tokenize(value)


HEADER = "#config-version=FGT60F-7.6.8-FW-build3744-1:opmode=0:vdom=0\n"
POLICY = 'config firewall policy\nedit 7\nset srcaddr "West LAN" East\nnext\nend\n'


def attr(name, kind="text", default=None, required=False):
    return Attribute(name, kind, default, required, True, False, False, 64, 1, 100, ())
