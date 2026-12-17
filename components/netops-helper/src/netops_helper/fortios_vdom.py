"""FortiOS VDOM scope and ownership rules: the code is the Fortinet plugin's, this module is its name in the role.

Every name of the module (functions, classes, constants) is read from the plugin through ``plugin_host`` the first time
it is used (``plugin_host.shim``); an error of the plugin reaches the role as the error of the role. The exception
classes are the plugin's, so a role that catches ``fortios_vdom.<Error>`` catches the one the plugin raises.
"""

from . import plugin_host

__getattr__ = plugin_host.shim(globals(), "fortios_vdom", "fortinet")
