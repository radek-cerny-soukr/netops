#!/usr/bin/env bash
# Run installed unit test modules that need the isolated start of the product: root, PID 1 and a "serve" argument
# (tests/v1/test_admin_running_enrollment.py checks the live enrollment against the real target and audit locks and
# skips everywhere else, e.g. in the unprivileged shard containers of CI). A module that skips here fails.
# Usage: release/run_isolated_unit.sh TEST_IMAGE [MODULE...]   (default: test_admin_running_enrollment)
#        release/run_isolated_unit.sh TEST_IMAGE --exact TEST_ID...   (CI replacements only)
set -euo pipefail
if [ "$#" -lt 1 ]; then
  echo "usage: run_isolated_unit.sh TEST_IMAGE [MODULE...]" >&2
  exit 2
fi
image=$1
shift
modules=("$@")
[ "${#modules[@]}" -gt 0 ] || modules=(test_admin_running_enrollment)
# python is PID 1 and its command line carries "serve", as the gateway of the start does; the capabilities are
# those the start bootstrap needs (state ownership, the drop of the bounding set and of the identity to the role accounts), nothing else.
options=(--network none --read-only --tmpfs '/tmp:rw,nosuid,nodev,noexec,size=64m' --memory 2g
  --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID --cap-add SETPCAP --cap-add DAC_OVERRIDE --cap-add FOWNER
  --security-opt no-new-privileges --user 0:0 --workdir /opt/netops/tests --entrypoint python)
if [ "${modules[0]}" = --exact ]; then
  shift
  [ "$#" -gt 0 ] || exit 2
  exec docker run --rm -i "${options[@]}" "$image" -B - serve "$image" "$@" < "$(dirname "$0")/unit_completion.py"
fi
# shellcheck disable=SC2016  # the program is single-quoted on purpose
program='import sys, unittest
suite = unittest.defaultTestLoader.loadTestsFromNames(sys.argv[2:])
result = unittest.TextTestRunner(verbosity=2).run(suite)
for test, reason in result.skipped:
    print("SKIPPED %s: %s" % (test.id(), reason))
sys.exit(0 if result.wasSuccessful() and not result.skipped and result.testsRun else 1)'
exec docker run --rm "${options[@]}" "$image" -B -c "$program" serve "${modules[@]}"
