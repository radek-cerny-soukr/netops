"""FortiOS and FortiADC in the transport of the Helper engine: the prompt read and the refused identity.

The shared order of a read is in engine.py, which hands over what a function needs of it; `platform` is the catalogue
name."""

from __future__ import annotations

from types import MappingProxyType

# The inventory categories that a target lists itself, by platform.
LISTED_CATEGORIES = MappingProxyType({"fortinet": ("wtp_ids",)})
# The platforms whose host key line is built from the enrolled pin, without a scan.
PINNED_KEY_PLATFORMS = frozenset({"fortinet", "fortiadc", "fortios"})


def require_output_standard(auth, platform: str, *, call) -> None:
    if platform == "fortinet":
        call("scope.require_output_standard", auth, platform, verified=auth.fortios_output_standard_verified)


def prompt_read(auth, platform: str, command: str, stdout_consumer, *, platforms, call, read):
    """A read at the prompt when the plugin takes it so, else None."""
    if platform in platforms and call(
            "scope.uses_prompt_read", auth, platform, platform=platform, stdout_consumer=stdout_consumer):
        return read(auth, platform, command)
    return None


def identity_refusal(platform: str, reason: str) -> str | None:
    """The text for an identity command that FortiOS refused, None for another reason or platform."""
    if platform == "fortinet" and reason == "identity_refused":
        return ("The live device refused the identity command `get system status` (fortios); the account "
                "may lack the permission to run it (FortiOS admin profile `cli-get enable`). "
                "No query output was returned")
    return None


def product_name(platform: str) -> str:
    return "fortios" if platform == "fortinet" else platform
