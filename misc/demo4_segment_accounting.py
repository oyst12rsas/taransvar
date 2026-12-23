#!/usr/bin/env python3
"""Summarize currently tracked TCP and UDP flows for a Demo 4 source segment."""

import argparse
import ipaddress
import json
import re
import subprocess


def summarize(records, segment):
    totals = {
        name: {"flows": 0, "packets": 0, "bytes": 0}
        for name in ("tcp", "udp")
    }
    for line in records.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[2] not in totals:
            continue
        sources = re.findall(r"\bsrc=(\S+)", line)
        if not sources or ipaddress.ip_address(sources[0]) not in segment:
            continue
        # Conntrack emits the original direction first, followed by the reply.
        original = line.split("src=", 2)[1]
        packets = re.search(r"\bpackets=(\d+)", original)
        octets = re.search(r"\bbytes=(\d+)", original)
        bucket = totals[fields[2]]
        bucket["flows"] += 1
        if not packets or not octets:
            bucket["packets"] = bucket["bytes"] = None
        elif bucket["bytes"] is not None:
            bucket["packets"] += int(packets[1])
            bucket["bytes"] += int(octets[1])
    return totals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("segment", type=ipaddress.ip_network, help="source CIDR")
    args = parser.parse_args()
    try:
        records = subprocess.check_output(
            ["conntrack", "-L", "-f", f"ipv{args.segment.version}", "-o", "extended"],
            text=True, timeout=10,
        )
        totals = summarize(records, args.segment)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Cannot read segment accounting: {error}\n")
    print(json.dumps({"segment": str(args.segment), "original_direction": totals}))


if __name__ == "__main__":
    main()
