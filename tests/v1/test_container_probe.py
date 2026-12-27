"""Docker reserves exit code 2, which the operator CLI uses for errors."""

import asyncio
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import AsyncMock, patch

from netops import health, launcher


ROOT = Path(__file__).resolve().parents[2]
PROBE = ["/usr/local/bin/netops", "health", "--probe"]


def health_cli(scenario):
    rpc = AsyncMock(return_value={"ready": scenario == "ready"})
    if scenario == "reset":
        rpc.side_effect = ConnectionResetError
    if scenario == "unexpected":
        rpc.side_effect = RuntimeError("private detail")

    def check():
        asyncio.run(health.check_roles(["auditor"]))
        print("ready")
        return 0

    with patch.object(health, "rpc", rpc), patch.object(health, "check", check):
        return launcher.main(container=True)


class ContainerProbe(unittest.TestCase):
    def test_probe_definitions(self):
        # Only the source tree contains the packaging files.
        if Path(__file__).resolve().parent == Path("/opt/netops/tests"):
            self.skipTest("Packaging files are not included in the installed tests")
        with self.subTest(file="Dockerfile"):
            lines = (ROOT / "Dockerfile").read_text(encoding="utf-8").splitlines()
            self.assertEqual([line for line in lines if line.startswith("HEALTHCHECK ")], [
                'HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 '
                f'CMD {json.dumps(PROBE)}'
            ])
        with self.subTest(file="compose.yaml"):
            compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
            self.assertIn(f"""    healthcheck:
      test: {json.dumps(["CMD", *PROBE])}
      interval: 30s
      timeout: 10s
      start_period: 20s
      retries: 3
""", compose)

    def test_health_exit_codes_and_output(self):
        for scenario, cli_code, probe_code in (("ready", 0, 0), ("unready", 2, 1), ("reset", 2, 1),
                                               ("unexpected", 2, 1)):
            with self.subTest(scenario=scenario):
                # Substitute only the executable so the same CLI and role check run in both processes.
                command = [sys.executable, "-B", __file__, scenario]
                cli = subprocess.run([*command, "health"], capture_output=True, timeout=10)
                probe = subprocess.run([*command, *PROBE[1:]], capture_output=True, timeout=10)
                self.assertEqual(cli.returncode, cli_code, cli.stderr)
                self.assertEqual(probe.returncode, probe_code, probe.stderr)
                self.assertEqual((probe.stdout, probe.stderr), (cli.stdout, cli.stderr))
                if cli_code:
                    self.assertNotIn(b"private detail", cli.stderr)
                    self.assertIn(b"operation failed without automatic retry", cli.stderr)
                    self.assertEqual(b"A role is not ready" in cli.stderr, scenario == "unready")
                else:
                    self.assertEqual(cli.stdout, b"ready\n")

    def test_argument_errors_reserve_exit_two_for_the_operator(self):
        for options, code in ((["--bad"], 2), (["--probe", "--bad"], 1), (["--bad", "--probe"], 1),
                              (["--probe=yes"], 1), (["--pro"], 2)):
            with self.subTest(options=options):
                result = subprocess.run([sys.executable, "-B", __file__, "ready", "health", *options],
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertIn(b"error:", result.stderr)
                self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    if sys.argv[1:2] in (["ready"], ["unready"], ["reset"], ["unexpected"]):
        raise SystemExit(health_cli(sys.argv.pop(1)))
    unittest.main()
