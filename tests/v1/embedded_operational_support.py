"""Shared rendering for the embedded operational CLI tests (kept out of the test modules so that no test class
is imported into a sibling module and discovered there a second time)."""
import shlex

from netops_helper import configuration as c, config_fortios


FIRMWARES = (('FortiGate-60F', '7.6.8', '3744'), ('FortiGate-VM64', '8.0.2', '0251'))
CHUNKS = (1, 7, 65536)


class RenderMixin:
    def render(self, script, chunk=7, firmware=FIRMWARES[0], forbidden=()):
        raw = 'config system auto-script\nedit diagnostic\nset script ' + shlex.quote(script) + '\nnext\nend\n'
        stream = c.StreamRedactor(forbidden, 'all', policy=config_fortios.policy_for(firmware))
        try:
            data = raw.encode()
            for index in range(0, len(data), chunk):
                stream.feed(data[index:index + chunk])
            content, hidden, count = stream.finish()
            return content.page(0, content.total)[0], stream.summary()
        finally:
            stream.close()
