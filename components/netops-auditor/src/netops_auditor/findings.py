"""Finding types shared with the rule engine and consumers of Auditor records."""
from netops_core.domain_schema import (
    CLASSES, EVIDENCE_TYPES, FINGERPRINT_SEPARATOR, FINGERPRINT_VERSION, SEVERITIES,
    Finding, FingerprintError, checked_component, fingerprint_of,
)
