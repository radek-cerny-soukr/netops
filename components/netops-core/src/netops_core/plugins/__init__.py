"""Fixed plugin list in release order."""

from ..api import PluginV1
from . import ft

PLUGINS: tuple[PluginV1, ...] = (ft.declaration(),)
