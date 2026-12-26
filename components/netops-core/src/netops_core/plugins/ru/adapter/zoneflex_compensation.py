"""Compensating return for a device without an on-device timed return, save or configuration restore.

The device (Ruckus ZoneFlex standalone) changes a setting with one ``set`` command and offers no commit timer, no
rollback and no configuration export. Admin therefore guards a change itself:

* the plan names every step: the family, the object, the read command, the write command, the exact inverse command
  and the values before and after; the plan hash approves exactly these steps;
* the transaction (snapshot of the values before and the journal of the steps) is stored durably before the first
  write and after every state change of a step; Admin holds the lock of the whole device for the run;
* each step is written alone and read back in the same session; after the last step a new session reads every
  step back; the change is confirmed only when that happens before the confirmation deadline;
* every session (write and check) proves before its first read that it reached the device of the plan (the injected
  verify callback); another device is never written;
* the deadline is checked before every further write and again after the readback in a new session;
* on a refused or unanswered write, a failed readback, a lost session or a missed deadline Admin reads the actual
  state, writes the inverses of the changed steps in reverse order and verifies the return in the same and in a
  new session; an inverse answered without a confirmation is settled by reading the state in a new session;
* a step that settles over time (a radio) whose write was sent but never verified gets its inverse even when it still
  shows the value before, so a late transition cannot leave the value after behind a reported return;
* after a crash recover reads the actual state first; a value that is neither the value before nor the value after
  (or a device that refuses the inverse, or a returned step that no longer has its value before) is an incident:
  Admin writes nothing more and reports it;
* recover takes the commands and values from the approved plan (restore()); the journal supplies only the states.

The executor works on any family that can read one value with a ``get`` command and write it with a ``set``
command. Sessions, the journal and the clock are injected, so the module has no transport of its own.
"""

from __future__ import annotations

from dataclasses import dataclass
from time import sleep

PENDING = "pending"
SENDING = "sending"
SENT = "sent"
VERIFIED = "verified"
INVERSE_SENDING = "inverse_sending"
RETURNED = "returned"
STEP_STATES = (PENDING, SENDING, SENT, VERIFIED, INVERSE_SENDING, RETURNED)

PREPARED = "prepared"
WRITING = "writing"
VERIFYING = "verifying"
CONFIRMED = "confirmed"
COMPENSATING = "compensating"
REVERTED = "reverted"
INCIDENT = "incident"
REFUSED = "refused"
FINAL_PHASES = (CONFIRMED, REVERTED, INCIDENT, REFUSED)
PHASES = (PREPARED, WRITING, VERIFYING, COMPENSATING, *FINAL_PHASES)

STEP_FIELDS = ("family", "target", "read", "write", "inverse", "before", "after", "state")

# reason codes of the journal (the result of the operation carries them)
FOREIGN_BEFORE_WRITE = "zoneflex_foreign_change"
READ_UNAVAILABLE = "zoneflex_read_unavailable"
WRITE_REFUSED = "zoneflex_write_refused"
WRITE_UNCONFIRMED = "zoneflex_write_unconfirmed"
WRITE_UNANSWERED = "zoneflex_write_unanswered"
VERIFY_FAILED = "zoneflex_verify_failed"
VERIFY_UNAVAILABLE = "zoneflex_verify_unavailable"
CONFIRMATION_TIMEOUT = "zoneflex_confirmation_timeout"
INTERRUPTED = "zoneflex_interrupted"
INTERRUPTED_BEFORE_WRITE = "zoneflex_interrupted_before_write"
FOREIGN_STATE = "zoneflex_foreign_state"
INVERSE_REFUSED = "zoneflex_inverse_refused"
RETURN_UNVERIFIED = "zoneflex_return_unverified"
RECOVERY_REQUIRED = "zoneflex_recovery_required"
IDENTITY_MISMATCH = "zoneflex_identity_mismatch"
JOURNAL_MISMATCH = "zoneflex_journal_mismatch"

# sessions of one return: an inverse answered without a confirmation is read again in a new session once
RETURN_ATTEMPTS = 2
_AMBIGUOUS = "ambiguous"
_DONE = "done"


class Unreadable(Exception):
    """A read did not return one complete value of the family."""


class TransactionError(Exception):
    """A stored transaction that does not have the shape this module writes."""


class IdentityMismatch(Exception):
    """A session reached another device than the one of the plan (the verify callback raises it)."""


@dataclass(frozen=True)
class Step:
    family: str
    target: str
    read: str
    write: str
    inverse: str
    before: str
    after: str

    def journal(self) -> dict:
        return {"family": self.family, "target": self.target, "read": self.read, "write": self.write,
                "inverse": self.inverse, "before": self.before, "after": self.after, "state": PENDING}

    def reversed(self) -> Step:
        """The step of the undo: the inverse write is the change, the original write its inverse."""
        return Step(self.family, self.target, self.read, self.inverse, self.write, self.after, self.before)


def transaction(plan_sha256: str, identity: dict, steps, window_seconds: int) -> dict:
    """The durable snapshot and journal of one change, phase prepared (nothing written)."""
    steps = [step.journal() for step in steps]
    if not steps:
        raise TransactionError("a transaction needs at least one step")
    return {"plan_sha256": plan_sha256, "identity": dict(identity), "phase": PREPARED, "reason": None,
            "window_seconds": int(window_seconds), "steps": steps}


def check(document) -> dict:
    """Validate a transaction read back from the journal before recover acts on it."""
    if (not isinstance(document, dict) or document.get("phase") not in PHASES
            or not isinstance(document.get("steps"), list) or not document["steps"]
            or not isinstance(document.get("plan_sha256"), str) or not isinstance(document.get("identity"), dict)):
        raise TransactionError("the ZoneFlex transaction is unreadable")
    for step in document["steps"]:
        if (not isinstance(step, dict) or set(step) != set(STEP_FIELDS) or step["state"] not in STEP_STATES
                or not all(isinstance(step[name], str) for name in STEP_FIELDS)):
            raise TransactionError("a ZoneFlex transaction step is unreadable")
    return document


def steps_of(document) -> list:
    return [Step(*(step[name] for name in STEP_FIELDS[:-1])) for step in check(document)["steps"]]


def restore(document, *, plan_sha256: str, identity: dict, steps, window_seconds: int) -> dict:
    """The transaction of the journal rebuilt on the approved plan for recover.

    The commands, values, identity and window come from the plan (verified by its hash); the journal supplies only the
    phase, the reason and the state of each step. A journal that names other steps, values or another plan is not
    used: recover writes nothing on it."""
    document = check(document)
    steps = list(steps)
    if (document["plan_sha256"] != plan_sha256 or document["identity"] != dict(identity)
            or document.get("window_seconds") != int(window_seconds) or len(document["steps"]) != len(steps)
            or any({name: stored[name] for name in STEP_FIELDS[:-1]} != {
                name: value for name, value in step.journal().items() if name != "state"}
                for stored, step in zip(document["steps"], steps))):
        raise TransactionError("the ZoneFlex journal differs from the approved plan")
    restored = {name: value for name, value in document.items() if name in ("phase", "reason", "recovery")}
    restored.update(plan_sha256=plan_sha256, identity=dict(identity), window_seconds=int(window_seconds),
                    steps=[dict(step.journal(), state=stored["state"])
                           for stored, step in zip(document["steps"], steps)])
    return check(restored)


def written(result) -> bool:
    """Whether the answer of the device confirms a write."""
    return result.rc == 0 and result.complete and not result.stdout.strip()


class Executor:
    """Run, return and recover one transaction.

    settings maps a step name to an object with ``parse(stdout, target) -> str | None``. open_writer and
    open_checker return context managers of a session with ``run(get)`` and (writer only) ``write(set)``; both
    return a result with ``rc``, ``complete``, ``refusal`` and ``stdout``. journal(document) stores the transaction
    durably; clock() is a monotonic number of seconds. errors are the exceptions of a lost or refused session.
    verify(shell) runs first in every session and raises IdentityMismatch when the session reached another device;
    guard(shell) runs next in every write session and raises one of errors when the family may not be written now.
    A setting with ``settle = (attempts, seconds)`` is read again until it shows the expected value; wait(seconds)
    pauses between the reads (never past the confirmation deadline)."""

    def __init__(self, document, *, settings, open_writer, open_checker, journal, clock, errors, verify,
                 guard=lambda shell: None, wait=sleep):
        self.t = check(document)
        self.settings = settings
        self.guard = guard
        self.wait = wait
        self.open_writer = open_writer
        self.open_checker = open_checker
        self._journal = journal
        self.clock = clock
        self.errors = tuple(errors) + (Unreadable,)
        self.verify = verify

    # -- helpers ---------------------------------------------------------------------------------------------------
    def _save(self):
        self._journal(self.t)

    def _phase(self, phase, reason=None):
        self.t["phase"] = phase
        self.t["reason"] = reason
        self._save()
        return self.t

    def _state(self, step, state):
        step["state"] = state
        self._save()

    def _pending(self):
        """The return did not finish: the journal keeps the steps, recover reads the state again."""
        self.t["recovery"] = RECOVERY_REQUIRED
        self._save()
        return self.t

    def _read(self, shell, step, *, expected=None, deadline=None) -> str:
        setting = self.settings[step["family"]]
        attempts, interval = setting.settle or (1, 0)
        for attempt in range(attempts):
            result = shell.run(step["read"])
            value = setting.parse(result.stdout, step["target"]) if result.rc == 0 and result.complete else None
            if value is not None and (expected is None or value == expected):
                return value
            if attempt + 1 == attempts or (deadline is not None and self.clock() + interval >= deadline):
                break
            self.wait(interval)
        if value is None:
            raise Unreadable(step["read"])
        return value

    # -- apply -----------------------------------------------------------------------------------------------------
    def apply(self) -> dict:
        """Write the steps, verify them and confirm the change or return it. The transaction must be prepared and
        already stored."""
        if self.t["phase"] != PREPARED:
            raise TransactionError("only a prepared transaction is applied")
        failure = None
        deadline = None
        try:
            with self.open_writer() as shell:
                self.verify(shell)  # the device of the plan before any read
                self.guard(shell)
                for step in self.t["steps"]:
                    if self._read(shell, step) != step["before"]:
                        return self._phase(REFUSED, FOREIGN_BEFORE_WRITE)
                self._phase(WRITING)
                deadline = self.clock() + self.t["window_seconds"]
                for index, step in enumerate(self.t["steps"]):
                    # every further write starts only within the window: a step verified late returns the change
                    if index and self.clock() >= deadline:
                        failure = CONFIRMATION_TIMEOUT
                        break
                    self._state(step, SENDING)
                    try:
                        result = shell.write(step["write"])
                    except self.errors:
                        failure = WRITE_UNANSWERED
                        break
                    if not written(result):
                        failure = WRITE_REFUSED if result.refusal else WRITE_UNCONFIRMED
                        break
                    self._state(step, SENT)
                    if self._read(shell, step, expected=step["after"], deadline=deadline) != step["after"]:
                        failure = VERIFY_FAILED
                        break
                    self._state(step, VERIFIED)
        except IdentityMismatch:
            if self.t["phase"] == PREPARED:
                return self._phase(REFUSED, IDENTITY_MISMATCH)
            failure = failure or IDENTITY_MISMATCH
        except self.errors:
            if self.t["phase"] == PREPARED:
                return self._phase(REFUSED, READ_UNAVAILABLE)
            failure = failure or VERIFY_UNAVAILABLE
        if failure is not None:
            return self.compensate(failure)
        self._phase(VERIFYING)
        try:
            with self.open_checker() as check_session:
                self.verify(check_session)  # the device of the plan before any read
                for step in self.t["steps"]:
                    if self._read(check_session, step, expected=step["after"], deadline=deadline) != step["after"]:
                        failure = VERIFY_FAILED
                        break
        except IdentityMismatch:
            failure = IDENTITY_MISMATCH
        except self.errors:
            failure = VERIFY_UNAVAILABLE
        if failure is not None:
            return self.compensate(failure)
        if self.clock() > deadline:
            return self.compensate(CONFIRMATION_TIMEOUT)
        return self._phase(CONFIRMED)

    # -- return ----------------------------------------------------------------------------------------------------
    def compensate(self, reason) -> dict:
        """Return every step Admin may have written, newest first, and verify the return in a new session.

        A value that is neither the value before nor the value after, or a returned step that no longer has its value
        before, stops the return before any write: Admin does not overwrite a state it did not make."""
        self._phase(COMPENSATING, reason)
        touched = [step for step in self.t["steps"] if step["state"] != PENDING]
        for _attempt in range(RETURN_ATTEMPTS):
            try:
                outcome = self._return(touched)
            except IdentityMismatch:
                return self._phase(INCIDENT, IDENTITY_MISMATCH)
            except self.errors:
                return self._pending()
            if outcome != _AMBIGUOUS:
                break
        else:
            # the inverse stayed unconfirmed in every session: recover reads the state again
            return self._pending()
        if outcome != _DONE:
            return outcome
        try:
            with self.open_checker() as check_session:
                self.verify(check_session)  # the device of the plan before any read
                for step in touched:
                    if self._read(check_session, step, expected=step["before"]) != step["before"]:
                        return self._phase(INCIDENT, RETURN_UNVERIFIED)
        except IdentityMismatch:
            return self._phase(INCIDENT, IDENTITY_MISMATCH)
        except self.errors:
            return self._pending()
        self.t.pop("recovery", None)
        return self._phase(REVERTED, reason)

    def _return(self, touched):
        """One write session of the return: _DONE, _AMBIGUOUS (an inverse without a confirmation; the access closed
        the session, the next session reads the state again) or the settled transaction of an incident."""
        with self.open_writer() as shell:
            self.verify(shell)  # the device of the plan before any read
            self.guard(shell)
            # a radio can briefly report its old channel after an uncertain write: a written step is read until it
            # shows the value after (or the attempts end); a returned step is expected to show the value before
            observed = [(step, self._read(shell, step, expected=step["before"] if step["state"] == RETURNED
                                          else step["after"])) for step in touched]
            if any(value not in (step["before"], step["after"]) for step, value in observed):
                return self._phase(INCIDENT, FOREIGN_STATE)
            if any(step["state"] == RETURNED and value != step["before"] for step, value in observed):
                # the return of this step was verified: the value after now is a later change, not Admin's write
                return self._phase(INCIDENT, FOREIGN_STATE)
            for step, value in reversed(observed):
                # a step that settles over time and whose write was sent but never verified (and not refused by the
                # AP) may still change to the value after once the polling ended: it gets its inverse (which sets the
                # value it shows) instead of being taken as returned
                settling = (self.settings[step["family"]].settle and step["state"] in (SENDING, SENT)
                            and not (step["state"] == SENDING and self.t["reason"] == WRITE_REFUSED))
                if value == step["before"] and not settling:
                    self._state(step, RETURNED)
                    continue
                self._state(step, INVERSE_SENDING)
                result = shell.write(step["inverse"])
                if result.refusal:
                    return self._phase(INCIDENT, INVERSE_REFUSED)
                if not written(result):
                    return _AMBIGUOUS
                if self._read(shell, step, expected=step["before"]) != step["before"]:
                    return self._phase(INCIDENT, RETURN_UNVERIFIED)
                self._state(step, RETURNED)
        return _DONE

    def recover(self) -> dict:
        """Settle an interrupted transaction from the actual state of the device."""
        phase = self.t["phase"]
        if phase in FINAL_PHASES:
            return self.t
        if phase == PREPARED or all(step["state"] == PENDING for step in self.t["steps"]):
            # SENDING is stored before every write: no step in SENDING or later means no command was sent
            return self._phase(REFUSED, INTERRUPTED_BEFORE_WRITE)
        return self.compensate(self.t["reason"] or INTERRUPTED)


def settled(document) -> bool:
    return document.get("phase") in FINAL_PHASES
