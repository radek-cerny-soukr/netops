"""Run one disclosure upgrade step with replayed device SSH and isolated state."""

import asyncio
from contextlib import redirect_stdout, suppress
from datetime import datetime, timezone
from itertools import count
import io
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import patch

import httpx

from netops import __version__, bootstrap, certificates, cli, files, gateway, modes, state, worker


ROOT = files.STATE
SERVER = "disclosure-upgrade.example.invalid"
TARGET = "router-b"
SETTINGS = {
    "version": 1, "product_version": __version__, "server_name": SERVER,
    "external_port": 8443, "admin_enabled": False,
    "audit": {"mode": "local", "budget_bytes": 16777216, "segment_bytes": 4194304,
              "retention_seconds": 604800},
}
PROFILES = {
    "cisco_ios": ("platform_baseline_r2_20261117/iosv-version.out",
                  "platform_baseline_r2_20261117/iosv-config_read.out"),
    "arista_eos": ("arista_eos/eos_routing_ceos_4.36.1F/version_ro.out",
                   "arista_eos/eos_config_ceos_4.36.1F/running.out"),
}


class ReplayClock(datetime):
    @classmethod
    def now(cls, tz=None):
        value = cls(2026, 12, 1, tzinfo=timezone.utc)
        return value.astimezone(tz) if tz is not None else value.astimezone().replace(tzinfo=None)


def mode(*args):
    with patch.object(sys, "argv", ["netops", "mode", *args]), redirect_stdout(io.StringIO()) as stdout:
        assert cli.main() == 0, stdout.getvalue()
    if args == ("show",):
        return json.loads(stdout.getvalue())


def change(*args):
    mode("set", *args, "--reason", "disclosure compatibility check")


def first_start():
    # Keep certificate admission, the state lock and metadata conversion real. The gateway
    # and Helper below run in-process with isolated sockets instead of spawning OS users.
    with patch.object(bootstrap, "prepare"), patch.object(bootstrap, "demote"), \
         patch.object(bootstrap, "role_environment"), patch.object(bootstrap, "stop_requested", return_value=False), \
         patch.object(bootstrap.subprocess, "Popen"), \
         patch.object(bootstrap.os, "kill"), patch.object(gateway, "serve") as start:
        bootstrap.serve()
    assert start.call_count == 1
    settings = state.read_state_settings(ROOT)
    assert settings == start.call_args.args[0]
    return settings, start.call_args.kwargs


async def replay(family, platform, fixtures, settings, start, step):
    from netops_helper import configuration, engine

    version, running = (fixtures / path for path in PROFILES[platform])
    original = running.read_text()
    before, after = "hostname host01", "hostname host02"
    assert original.splitlines().count(before) == 1
    wire = family.Wire({**family.SPECS[platform], "identity": {"show version": version.read_text()},
                        "config": original})
    snapshot_numbers = count(1 if step == "seed" else 2)
    (files.RUNTIME / "helper").mkdir(parents=True, mode=0o700)
    with patch.object(engine.core_hostkey, "scan", side_effect=lambda host, *a, **k: host + " " + family.HOST_KEY), \
         patch.object(engine.core_ssh, "run_command", wire), \
         patch.object(worker.os, "getgroups", return_value=[files.TARGET_LOCK_GID]), \
         patch.object(configuration, "secrets", SimpleNamespace(token_hex=lambda n: f"{next(snapshot_numbers):0{2*n}x}")):
        helper = asyncio.create_task(worker.run("helper"))
        try:
            async with asyncio.timeout(30):
                while not (files.RUNTIME / "helper/worker.sock").exists():
                    if helper.done():
                        helper.result()
                    await asyncio.sleep(.01)
                app = await gateway.application(settings, ["helper"], [], **start)
                token = (ROOT / "gateway/token").read_text().strip()
                async with app.app.router.lifespan_context(app.app), httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=app), base_url=f"https://{SERVER}",
                        headers={"Authorization": "Bearer " + token,
                                 "Accept": "application/json, text/event-stream"}) as client:
                    result = await exercise(client, wire, platform, original, before, after, step)
                    assert wire.calls, "the replay did not reach the device transport"
                    return result
        finally:
            helper.cancel()
            with suppress(asyncio.CancelledError):
                await helper


async def exercise(client, wire, platform, original, before, after, step):
    init = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
        "protocolVersion": "2025-03-26", "capabilities": {},
        "clientInfo": {"name": "disclosure-upgrade", "version": "1"},
    }})
    init.raise_for_status()
    client.headers["MCP-Protocol-Version"] = init.json()["result"]["protocolVersion"]
    read_args = {"target": TARGET, "platform": platform, "section": "all", "include_all": True,
                 "redaction": "full", "limit": 48000}
    common = {"target": TARGET, "platform": platform}

    async def call(name, arguments):
        reply = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                                "params": {"name": name, "arguments": arguments}})
        reply.raise_for_status()
        response = reply.json()
        return response.get("result", response)

    if step == "seed":
        initial = (await call("config_read", read_args))["structuredContent"]
        approved_id = initial["snapshot_id"]
        approval = (await call("config_read", {**read_args, "snapshot_id": approved_id,
                                                "content_sha256": initial["content_sha256"],
                                                "approve_baseline": True}))["structuredContent"]
        assert approval["baseline_approved"] is True
        return approved_id
    if step == "standard":
        change("--disclosure", "standard")

    replies = {}
    changed = original.replace(before, after + "\nsnmp-server location fixture-room", 1)
    for label, config in (("unchanged", original), ("changed", changed)):
        wire.config = config
        read = await call("config_read", read_args)
        replies[f"read_{label}"] = read
        snapshot = read.get("structuredContent", {}).get("snapshot_id")
        if snapshot:
            replies[f"diff_{label}"] = await call("config_diff", {**common, "base_snapshot": "baseline",
                                                                 "other_snapshot": snapshot})
    if step in {"reference", "standard"}:
        # The normalizer timestamps this reply after the SSH transport returns.
        with patch("datetime.datetime", ReplayClock):
            replies["ssh_read"] = await call("ssh_read", {**common, "query": "version"})
    return replies


def main(step, platform, fixtures):
    files.UIDS.update(dict.fromkeys(files.UIDS, os.geteuid()))
    with patch.object(modes, "euid", return_value=0):
        if step == "show":
            return mode("show")
        if step != "seed":
            settings, start = first_start()
            if step == "upgrade":
                return {"startup": start, "state_version": settings["product_version"]}
            if step == "set-axes":
                change("--disclosure", "standard")
                change("--device", TARGET, "--disclosure", "strict")
                change("--device", "router-a", "--disclosure", "standard")
                return mode("show")
            if step == "clear-axes":
                for scope in ((), ("--device", TARGET), ("--device", "router-a")):
                    change(*scope, "--clear-axis", "disclosure")
                return mode("show")
            if step not in {"reference", "strict", "standard"}:
                raise ValueError(f"unknown replay step {step}")
        import test_config_diff_ios_family as family

        if step == "seed":
            assert __version__ == "1.0.19"
            settings, start = SETTINGS, {}
            for role in ("gateway", "helper"):
                (ROOT / role).mkdir(parents=True, mode=0o700)
            files.write_private(ROOT / "gateway/config.json", json.dumps(settings).encode())
            files.write_private(ROOT / "gateway/token", b"offline-disclosure-upgrade-fixture-credential\n")
            certificates.create_ca(SERVER)
            certificates.renew(SERVER)
            bootstrap.pseudonym_root()
            family._inventory(ROOT / "helper", family.SPECS[platform])
            family._vault(ROOT / "helper", family.SPECS[platform], family.A_SECRET)
            change("--admin-gate", "warn")
            change("--device", TARGET, "--admin-gate", "enforce")
            mode("accept-firmware", "--platform", "eos", "--firmware", "4.36.1F", "--all-devices",
                 "--reason", "preserve existing acceptance")
        return asyncio.run(replay(family, platform, fixtures, settings, start, step))


if __name__ == "__main__":
    print(json.dumps(main(sys.argv[1], sys.argv[2], Path(sys.argv[3]))))
