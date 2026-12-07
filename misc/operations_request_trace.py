"""Shared request identity helpers for TaraSec model calls."""

import ipaddress
import json
import subprocess
import uuid


def local_source_ip():
    """Return this node's NetBird IPv4 address, or a visible local IPv4 fallback."""
    try:
        result = subprocess.run(
            ["netbird", "status", "--json"], capture_output=True, text=True,
            timeout=3, check=True,
        )
        value = json.loads(result.stdout)
        address = str(value.get("netbirdIp", "")).split("/", 1)[0]
        if ipaddress.ip_address(address).version == 4:
            return address
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        pass

    try:
        result = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "scope", "global"],
            capture_output=True, text=True, timeout=3, check=True,
        )
        addresses = []
        for line in result.stdout.splitlines():
            fields = line.split()
            if "inet" not in fields:
                continue
            address = fields[fields.index("inet") + 1].split("/", 1)[0]
            if ipaddress.ip_address(address).version == 4:
                addresses.append((fields[1].rstrip(":"), address))
        # Prefer a WireGuard/NetBird interface when the CLI is unavailable.
        for interface, address in addresses:
            if interface.startswith(("wt", "wg", "nb")):
                return address
        if addresses:
            return addresses[0][1]
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        pass
    return "unknown"


def new_request_trace():
    """Allocate a unique ID for one outbound model request."""
    return {"request_id": uuid.uuid4().hex, "source_ip": local_source_ip()}
