#!/usr/bin/env python3
"""Raw-datagram probes for the quic_preread module error paths.

Sends two datagrams to the stream listener:
  1. random garbage, which is not a QUIC datagram at all;
  2. a QUIC long header packet with an unknown version, which is
     recognized as QUIC, but cannot be decrypted.

Both must be passed through without breaking the listener or any
variables: garbage leaves all variables unset, the unknown version
sets $quic_preread_version and $quic_preread_dcid.

Usage: raw_packets.py [port]
"""

import os
import socket
import struct
import sys

port = int(sys.argv[1]) if len(sys.argv) > 1 else 443

# each probe gets its own socket, and so its own source address and
# stream session: datagrams from one address belong to one session,
# and the preread phase only sees the first of them
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

# not a QUIC datagram
sock.sendto(os.urandom(64), ("127.0.0.1", port))

sock.close()
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

# long header, fixed bit set, unknown version, 8-byte DCID, empty SCID
packet = (
    struct.pack(">B", 0xC0)
    + struct.pack(">I", 0x1A2A2A2A)
    + b"\x08"
    + os.urandom(8)
    + b"\x00"
    + b"\x00" * 100
)
sock.sendto(packet, ("127.0.0.1", port))

sock.close()
print("raw probes sent")
