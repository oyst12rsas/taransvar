#!/usr/bin/env python3
"""Send one netlink message to tarakernel (NETLINK_USER 31), framed exactly as
taralink's send_to_kernel() does: nlmsg_len = NLMSG_SPACE(strlen), zero
padding, no explicit NUL. When strlen % 4 == 0 there is no NUL at all, which
the kernel side must handle.

    nlsend.py "<message>" [align4]

align4 pads the message with trailing spaces to strlen % 4 == 0.
"""
import os
import socket
import struct
import sys

NETLINK_USER = 31
NLMSG_HDRLEN = 16

msg = sys.argv[1].encode()
if len(sys.argv) > 2 and sys.argv[2] == "align4":
    msg += b" " * ((4 - len(msg) % 4) % 4)

space = (NLMSG_HDRLEN + len(msg) + 3) & ~3          # NLMSG_SPACE(len)
packet = struct.pack("=IHHII", space, 0, 0, 0, os.getpid()) + msg
packet += b"\0" * (space - len(packet))

sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_USER)
sock.bind((0, 0))
sock.sendto(packet, (0, 0))
print(f"sent {len(msg)} bytes (len%4={len(msg) % 4}) as uid {os.getuid()}")
