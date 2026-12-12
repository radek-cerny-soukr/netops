"""Test support for the state key of NetOps 1.0.22.

The key directory outside the state volume holds the state key, and every role process has the derived key as
its runtime key file, as the privileged start provides them (state_key.ensure and state_key.provide run as root,
which the tests replace). Token files hold records, never the token.
"""
import base64
import os
from pathlib import Path
import tempfile
from unittest.mock import patch

from netops import access_tokens, state_key
from netops.files import write_private
from netops import state_seal


def install(stack):
    """Enter the key directory and the runtime key of this test process into stack; return the runtime key."""
    directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
    keys = directory / "netops-key"
    keys.mkdir(mode=0o700)
    write_private(keys / state_key.KEY_NAME, base64.b64encode(os.urandom(state_seal.KEY_BYTES)) + b"\n")
    stack.enter_context(patch.object(state_key, "KEY_DIRECTORY", keys))
    runtime = directory / "runtime.key"
    value = state_key.derive(state_key.master(), state_key.STATE_PURPOSE)
    write_private(runtime, value)
    stack.enter_context(patch.dict(os.environ, {state_seal.KEY_FILE_ENV: str(runtime)}))
    return value


def token_record(token, name=access_tokens.OWNER_FILE):
    """The private record of a token file for the installed state key."""
    return access_tokens.record(token, state_key.key(), name)


def gateway_token(token, name=access_tokens.OWNER_FILE):
    """A token record for gateway tests that only check presented tokens (the gateway never decrypts it)."""
    return access_tokens.record(token, os.urandom(state_seal.KEY_BYTES), name)


def gateway_record(token, name=access_tokens.OWNER_FILE):
    """The checked record of a token as the gateway reads it from its token file (for gateway test doubles)."""
    return access_tokens.parse(gateway_token(token, name))


def module_fixture():
    """setUpModule and tearDownModule that install the state key for every test of a module."""
    from contextlib import ExitStack

    stack = ExitStack()

    def set_up():
        install(stack)

    return set_up, stack.close
