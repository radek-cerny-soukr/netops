"""What a command pays before it reaches the device: imports of the command and the profile files."""
import subprocess
import sys


def run(code):
    done = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


def test_the_command_line_loads_no_server():
    heavy = ("netops.gateway", "fastmcp", "uvicorn", "starlette")
    assert run("import sys, netops.operator; print([name for name in %r if name in sys.modules])" % (heavy,)) == "[]"


def test_the_profile_files_are_checked_once_per_process():
    # in a process of its own: the fixtures of this suite keep the profiles themselves
    assert run("""
from netops_admin import profiles
parse, parsed = profiles.parse_profile, []
profiles.parse_profile = lambda document: parsed.append(1) or parse(document)
first = profiles.load_profiles()
count = len(parsed)
first.clear()
print(count > 0, len(profiles.load_profiles()) == count, len(parsed) == count)
""") == "True True True"
