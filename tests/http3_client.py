#!/usr/bin/env python3
"""Minimal HTTP/3 client used to test the quic_preread module.

Connects to the given host, performs an HTTP/3 GET request and prints
the response body.  The SNI sent in the TLS ClientHello is the host
name, which is what the quic_preread module extracts for routing.

Usage: http3_client.py <host> [port]
"""

import asyncio
import ssl
import sys

from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived
from aioquic.quic.configuration import QuicConfiguration


class HttpClient(QuicConnectionProtocol):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._http = H3Connection(self._quic)
        self._data = {}
        self._waiters = {}

    async def get(self, authority, path="/"):
        stream_id = self._quic.get_next_available_stream_id()
        self._http.send_headers(
            stream_id,
            [
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", authority.encode()),
                (b":path", path.encode()),
                (b"user-agent", b"quic-preread-test"),
            ],
            end_stream=True,
        )
        self.transmit()

        waiter = self._loop.create_future()
        self._waiters[stream_id] = waiter

        return await asyncio.wait_for(waiter, 10)

    def quic_event_received(self, event):
        for http_event in self._http.handle_event(event):
            if isinstance(http_event, DataReceived):
                buf = self._data.setdefault(http_event.stream_id, bytearray())
                buf += http_event.data
                if http_event.stream_ended:
                    waiter = self._waiters.pop(http_event.stream_id, None)
                    if waiter is not None and not waiter.done():
                        waiter.set_result(bytes(buf))


async def main():
    host = sys.argv[1]
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 443

    configuration = QuicConfiguration(
        is_client=True,
        alpn_protocols=H3_ALPN,
        verify_mode=ssl.CERT_NONE,
    )

    async with connect(
        host,
        port,
        configuration=configuration,
        create_protocol=HttpClient,
        wait_connected=True,
    ) as client:
        body = await client.get(host)
        sys.stdout.write(body.decode("utf-8", "replace"))


if __name__ == "__main__":
    asyncio.run(main())
