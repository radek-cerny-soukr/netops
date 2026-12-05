"""Account-helper and nftables tool stubs for the shell-based fake host."""

import json
from pathlib import Path

from netops_admin import linux_account_host as host, linux_firewall as firewall

FIXTURES = Path(__file__).parent / "fixtures" / "linux_admin"


def user_state(root, state, name, key):
    account = state.get("accounts", {}).get(name)
    observed = {"account": account}
    if key == "-":
        if account is None:
            used = {value["uid"] for value in state.get("accounts", {}).values()}
            uid = next(uid for uid in range(1100, 1200) if uid not in used)
            return {"state": observed, "create": {"uid": uid, "gid": 100,
                                                    "home_exists": (root / "home" / name).exists()}}
        return {"state": observed, "has_data": bool(list((root / "home" / name).iterdir()))}
    path = root / "home" / name / ".ssh/authorized_keys"
    head, line, tail = host.split_block(path.read_bytes() if path.exists() else b"", key)
    staged = root / "etc/netops-admin/keys" / (key + ".pub")
    files = "file" if path.exists() else "dir" if path.parent.exists() else "none"
    return {"state": dict(observed, key=host.fingerprint(line) if line else None, other=host.digest(head + tail),
                          files=files),
            "candidate": host.fingerprint(staged.read_bytes()) if staged.exists() else None,
            "appendable": bool(line or not head or head.endswith(b"\n"))}


def getent(state, name):
    actual = state.get("accounts", {}).get(name)
    if name == "daemon":
        return 0, (FIXTURES / "getent-passwd-daemon.txt").read_text(), ""
    if actual is None:
        return 2, "", ""
    return 0, ("%s:x:%(uid)d:%(gid)d:%(gecos)s:%(home)s:%(shell)s\n".replace("%s", name) % actual), ""


def helper(root, args):
    from fake_linux import load_state, save_state

    root = Path(root)
    state = load_state(root)
    action, *rest = args
    if action == "inspect":
        return 0, json.dumps(user_state(root, state, *rest)) + "\n", ""
    if action == "verify":
        # like the helper: one answer for the expected digest of the state
        name, key, expected = rest
        current = user_state(root, state, name, key)["state"]
        return 0, ("match" if host.digest(host.encoded(current)) == expected else "differs") + "\n", ""
    if action == "shell":
        return (0 if host.SHELL.fullmatch(rest[0]) else 1), "", ""
    guard = root / "var/lib/netops-admin" / rest[0]
    if action == "snapshot":
        spec = json.loads(rest[1])
        current = user_state(root, state, spec["name"], spec["key"])["state"]
        if host.digest(host.encoded(current)) != spec["before"]:
            return 1, "", ""
        (guard / "backup").write_bytes(host.encoded(current))
        (guard / "account").write_bytes(host.encoded(spec))
        if spec["key"] != "-":
            path = root / "home" / spec["name"] / ".ssh/authorized_keys"
            _, prior, _ = host.split_block(path.read_bytes() if path.exists() else b"", spec["key"])
            (guard / "key").write_bytes(prior)
        return 0, "", ""
    spec = json.loads((guard / "account").read_bytes())
    name, key = spec["name"], spec["key"]
    before = json.loads((guard / "backup").read_bytes())
    after = spec["after"]
    expected, desired = (after, before) if action == "restore" else (before, after)
    now = user_state(root, state, name, key)
    if now["state"] == desired:
        return 0, "", ""
    if now["state"] != expected:
        return 1, "", ""
    home = root / "home" / name
    if key == "-":
        target = desired["account"]
        accounts = state.setdefault("accounts", {})
        if target is None:
            if now["has_data"]:
                accounts[name]["expiry"] = 1
            else:
                del accounts[name]
                home.rmdir()
        else:
            accounts[name] = target
            home.mkdir(parents=True, exist_ok=True)
        save_state(root, state)
    else:
        path = home / ".ssh/authorized_keys"
        head, _, tail = host.split_block(path.read_bytes() if path.exists() else b"", key)
        source = (guard / "key") if action == "restore" else root / "etc/netops-admin/keys" / (key + ".pub")
        line = source.read_bytes().strip() if desired["key"] is not None else b""
        if not line and desired.get("files") in ("none", "dir"):
            # like the helper: the undo of a key creation removes the authorized_keys and .ssh it made
            if host.assemble(head, line, tail, key):
                return 1, "", ""
            path.unlink(missing_ok=True)
            if desired["files"] == "none":
                path.parent.rmdir()
            return 0, "", ""
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(host.assemble(head, line, tail, key))
    return 0, "", ""


def nft(root, args):
    from fake_linux import load_state, save_state

    state = load_state(root)
    args = list(args)
    if args[0] == "-j":
        rules = state.get("nft", {})
        if not rules:
            return 1, "", (FIXTURES / "nft-list-absent.txt").read_text()
        template = json.loads((FIXTURES / "nft-list-netops.json").read_text())["nftables"]
        rows = template[:3]
        for seq, (key, values) in enumerate(sorted(rules.items()), start=2):
            family = "ip6" if ":" in values["source"] else "ip"
            expr = []
            for field, attr in (("saddr", "source"), ("daddr", "destination")):
                addr, length = values[attr].split("/")
                expr.append(match(family, field, {"prefix": {"addr": addr, "len": int(length)}}))
            expr.extend([match(values["protocol"], "dport", values["port"]), {values["verdict"]: None}])
            rows.append({"rule": {"family": "inet", "table": "netops", "chain": "input", "handle": seq,
                                  "comment": key, "expr": expr}})
        return 0, json.dumps({"nftables": rows}) + "\n", ""
    prefix = b"add table inet netops\ndelete table inet netops\n"
    data = Path(args[2]).read_bytes()
    assert data.startswith(prefix) and args[1] == "-f"
    rules = firewall.parse_file(data[len(prefix):] or None)
    if args[0] == "-c":
        return (1 if state.get("nft_invalid") else 0), "", ""
    assert args[0] == "-n"
    state["nft"] = rules
    save_state(root, state)
    return 0, "", ""


def match(protocol, field, right):
    return {"match": {"op": "==", "left": {"payload": {"protocol": protocol, "field": field}}, "right": right}}
