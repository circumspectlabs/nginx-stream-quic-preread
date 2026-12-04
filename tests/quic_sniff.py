#!/usr/bin/env python3
"""UDP sniffer proxy for debugging the quic_preread module.

Listens on a UDP port, forwards all datagrams to the real listener and
saves the first datagram of every new source address to a file.

Usage: quic_sniff.py <listen_port> <target_port> [save_path]
"""

import socket
import sys
import time

listen_port = int(sys.argv[1])
target_port = int(sys.argv[2])
save_path = sys.argv[3] if len(sys.argv) > 3 else "/tmp/dat.bin"

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", listen_port))

# the upstream we forward to
upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
upstream.connect(("127.0.0.1", target_port))

# responses from upstream go back through this socket; relay them
sock.setblocking(False)
upstream.setblocking(False)

seen_sources = {}

print(f"sniffing {listen_port} -> {target_port}, saving first datagrams to {save_path}", flush=True)

while True:
    time.sleep(0.002)
    try:
        data, addr = sock.recvfrom(65535)
    except BlockingIOError:
        data = None

    if data is not None:
        if addr not in seen_sources:
            with open(f"{save_path}.{addr[1]}", "wb") as f:
                f.write(data)
            print(f"saved {len(data)} bytes from {addr} to {save_path}.{addr[1]}", flush=True)
            seen_sources[addr] = True
        upstream.send(data)

    try:
        resp, _ = upstream.recvfrom(65535)
        sock.sendto(resp, addr)
    except BlockingIOError:
        pass
    except NameError:
        # no datagram yet, addr is undefined
        pass
