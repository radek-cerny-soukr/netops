"""HTTPS client shared by the capture and check-intent operator commands."""
import os
import ssl
import sys
from urllib.parse import urlsplit

import httpx

from netops_core.inputs import read_regular


def client(args, timeout):
    parts = urlsplit(args.endpoint)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None
            or parts.path != "/mcp" or parts.query or parts.fragment):
        raise ValueError("invalid NetOps endpoint")
    option = "--token-file"
    try:
        token = read_regular(args.token_file, 256).decode("ascii").strip()
        if len(token) < 32 or not token.isascii() or any(char.isspace() for char in token):
            raise ValueError("invalid NetOps token")
        option = "--ca"
        ca = ssl.create_default_context(cafile=args.ca)
    except PermissionError:
        uid = os.geteuid()
        print(f"netops: UID {uid} cannot read {option}. Use a separate copy owned by UID {uid} "
              f"(mode 0600) in a directory owned by UID {uid} (mode 0700) with accessible parent directories.",
              file=sys.stderr)
        raise
    return httpx.Client(verify=ca, trust_env=False, timeout=timeout, headers={
        "Authorization": "Bearer " + token, "Accept": "application/json, text/event-stream",
    })
