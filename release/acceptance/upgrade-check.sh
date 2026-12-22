#!/usr/bin/env bash
# Offline transfer regression against the installed candidate. This produces no
# release acceptance report and never mounts an operator's state or key directory.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
. "${1:-$HERE/release.env}"
: "${TO_IMAGE:?}"
read -r -a docker_command <<< "${DOCKER:-docker}"
candidate=$(sed -n 's/^__version__ = "\([^"]*\)"$/\1/p' "$ROOT/src/netops/__init__.py")

# The fixed export exercises a historical format independently of the running
# product. The round trip also starts real role workers and checks TLS and audit.
exec "${docker_command[@]}" run --rm --name "${NONCE:-netops-transfer-$$}-check" \
  --network none --read-only --security-opt no-new-privileges --cap-drop ALL \
  --user 0:0 --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
  --cap-add SETUID --cap-add SETGID --cap-add SETPCAP \
  --tmpfs /tmp:rw,nosuid,nodev,size=64m,mode=1777 \
  --tmpfs /pytmp:rw,nosuid,nodev,size=2g,mode=1777 -e TMPDIR=/pytmp -e HOME=/tmp \
  -v "$ROOT/components/netops-admin/tests:/repo/admin-tests:ro" -e PYTHONPATH=/repo/admin-tests \
  -v "$ROOT/tests:/repo/tests:ro" -w /repo/tests --entrypoint python "$TO_IMAGE" -B -c '
import unittest
import sys
from netops import __version__
from test_export import check_transfer
from test_export_format import GOLDEN, GOLDEN_VERSION, split

source, target = sys.argv[1:]
header, _ = split(GOLDEN)
check_transfer(source, target, __version__, sample=header["product_version"], expected_sample=GOLDEN_VERSION)
suite = unittest.defaultTestLoader.loadTestsFromNames([
    "test_export.ExportTests.test_old_volumes_refused_before_lock_or_export",
    "test_export_import_e2e.EnvelopeTests.test_golden",
    "test_export_import_e2e.EnvelopeTests.test_import_example",
    "test_export_import_e2e.EnvelopeTests.test_export_import",
])
result = unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
' "${FROM_VERSION:-}" "$candidate"
