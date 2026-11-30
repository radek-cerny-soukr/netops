"""Durable changeset state, separate from the journal and quotas of device operations."""
from __future__ import annotations

from contextlib import contextmanager
import os
import secrets

from netops_admin import execute, state
from netops_admin.changeset.model import valid_state, refuse
from netops_admin.errors import Rejected
from netops_admin.jsontext import parse
from netops_core.inputs import InputError, read_regular

SERVER_INSTANCE = secrets.token_hex(16)


class Journal:
    def __init__(self, runtime, changeset_id):
        self.runtime = runtime
        self.id = changeset_id
        self.root = runtime.store.root / "changesets"

    def path(self, kind):
        return self.root / kind / (self.id + ".json")

    def directory(self, name):
        return state._directory(self.root / name)

    @contextmanager
    def lock(self):
        try:
            state._directory(self.root)
            lock = state.DeviceLock(self.directory("locks") / (self.id + ".lock"))
            lock.__enter__()
        except Rejected as error:
            if error.reason_codes == ["unspecified_refusal"]:
                raise refuse("changeset_running", "Another process holds this changeset") from None
            raise
        except OSError:
            raise self.runtime.store.unreadable(self.root / "locks") from None
        try:
            yield
        finally:
            lock.__exit__(None, None, None)

    def read(self, kind):
        path = self.path(kind)
        for directory in (self.root, path.parent):
            if directory.is_symlink():
                raise self.runtime.store.unreadable(directory)
        try:
            document = parse(read_regular(path, state.MAX_STATE_BYTES, follow=False))
            if not isinstance(document, dict) or not valid_state(kind, document, self.id):
                raise ValueError
        except FileNotFoundError:
            return None
        except (OSError, ValueError, InputError):
            raise self.runtime.store.unreadable(path) from None
        return document

    def write(self, kind, document):
        path = self.path(kind)
        try:
            self.directory(kind)
            state.write_atomic(path, document)
        except (OSError, ValueError):
            raise self.runtime.store.unreadable(path) from None

    def create(self, document):
        path = self.path("records")
        try:
            directory = self.directory("records")
            with state._atomic_lock(directory):
                temporary = directory / (".%s.%s.tmp" % (path.name, secrets.token_hex(8)))
                state._write_atomic(temporary, document)
                try:
                    os.link(temporary, path)
                finally:
                    temporary.unlink()
                state._fsync_directory(directory)
        except FileExistsError:
            raise refuse("changeset_id_reused", "This changeset ID was already used") from None
        except (OSError, ValueError):
            raise self.runtime.store.unreadable(path) from None

    def take_ticket(self):
        try:
            return self.read("tickets")
        finally:
            self.discard("tickets")

    def discard(self, kind):
        path = self.path(kind)
        try:
            if path.parent.is_symlink() or self.root.is_symlink():
                raise self.runtime.store.unreadable(path)
            path.unlink()
            state._fsync_directory(path.parent)
        except FileNotFoundError:
            pass
        except OSError:
            raise self.runtime.store.unreadable(path) from None

    def generation(self, steps):
        return {step["device"]: execute._generation(self.runtime, step["device"]) for step in steps}

    def issue(self, kind, sha256, steps):
        self.write("tickets", {
            "kind": kind, "sha256": sha256, "server_instance": SERVER_INSTANCE,
            "issued_at": self.runtime.store.budget_now(), "generation": self.generation(steps),
        })

    def redeem(self, ticket, kind, sha256, steps):
        if (ticket is None or ticket["kind"] != kind or ticket["sha256"] != sha256
                or ticket["server_instance"] != SERVER_INSTANCE
                or not 0 <= self.runtime.store.budget_now() - ticket["issued_at"] <= execute.PREVIEW_TICKET_SECONDS
                or ticket["generation"] != self.generation(steps)):
            raise refuse("changeset_preview_not_issued", "Run a fresh changeset preview on this server and approve it")
