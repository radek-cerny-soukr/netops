"""Disclosure: what of a device output, an error or a record may leave a process (docs/security/secret-classes.md,
redaction-versions.md and disclosure-modes.md, §83).

The modules of this package carry the shared contract of the roles; they import only the standard library and Core:

* ``spans``: the original credential ranges carried through every text substitution (``Marked``), their
  translation through JSON escaping and the final placeholders of the ranges;
* ``redaction``: the response redaction of every output (labels, values of the secret classes, private keys, known
  secrets, overlapping JSON tokens and the final credential-attribute pass);
* ``public``: the public projection of a stored document with the caller's placeholder;
* ``classes``: the closed list of secret classes;
* ``pseudonyms``: stable pseudonyms of names that must not leave NetOps in plain text;
* ``failed_logins``: which names of failed logins stay visible and which get a pseudonym;
* ``secret_syntax_indented`` and ``secret_syntax_junos``: the dialect rules of the secret classes of Cisco IOS,
  IOS XE, NX-OS, Arista EOS and Junos, shared by the Helper configuration captures and the Admin save texts.

``strict_markers``, ``strict_projection``, ``strict_subset`` and ``strict_log`` hold the common core of the
strict view: placeholders and class markers, the projection engine with its decision contract, the proof that
strict is a subset of standard and the generic log grammar.  Grammars, tables and marker families of one
operating system are supplied by its plugin or adapter; the strict modules name none.

The final credential-attribute pass (``netops_core.credential_attributes``) and the terminal form of untrusted text
(``netops_core.terminal_text``) are Core modules already and stay where they are.
"""
from types import SimpleNamespace

from . import secret_syntax_indented


def _dialect_rules(compile_rule, storage_type, value):
    from netops_core.disclosure.credential_steps import _arista_masking

    return _arista_masking().dialect_rules(compile_rule, storage_type, value)


def _command_layer():
    from netops_core.disclosure.credential_steps import _cisco_masking

    rules = _cisco_masking()
    return SimpleNamespace(
        octet_rule=rules.octet_rule, to_end=rules.to_end, skip_rule=rules.skip_rule,
        starts_public_block=rules.starts_public_block, ends_public_block=rules.ends_public_block,
    )


# Supply the mandatory rules on first use, keeping the dialect independent of Core imports.
secret_syntax_indented._dialect_rules = _dialect_rules
secret_syntax_indented._command_layer = _command_layer
