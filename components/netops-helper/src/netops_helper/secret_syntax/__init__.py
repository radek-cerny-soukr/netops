"""Dialect rules of the secret classes (netops_core.secret_classes, docs/security/secret-classes.md).

One module per platform family. Each module finds the *value* of a secret in one line or command of its
CLI dialect and masks only that value; the command, its keywords, names, addresses and every other
character of the line stay as the device printed them. The configuration captures, the logged commands
and the Admin public texts of a platform use the same module.
"""
