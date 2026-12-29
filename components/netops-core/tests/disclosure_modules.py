"""Disclosure modules covered by each import policy. All three cover the package initializer."""

STRICT_MODULES = ("strict_markers", "strict_projection", "strict_subset", "strict_log")
CORE_MODULES = ("__init__", *STRICT_MODULES)
CLASS_MODULES = ("__init__", "classes", "failed_logins", "pseudonyms")
VIEW_MODULES = ("config_strict", "derived_strict", "device_logs")  # views that read the strict package and the Core tools
OUTPUT_MODULES = ("__init__", "config_text", "public", "redaction", "spans", "tracked_spans", "sanitize_rules",
                  "response_floor", "response_chain", "credential_steps", "embedded_credentials", "config_history")
# The dialect rules use the standard library only. The Cisco wrapper also uses the shared indented syntax.
GRAMMAR_MODULES = {
    "secret_syntax_indented": "disclosure",
    "secret_syntax_cisco": "plugins/cs/disclosure",
    "secret_syntax_junos": "plugins/ju/disclosure/disclosure",
}
