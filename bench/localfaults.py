"""Extra local misbehaving servers for the evaluation, one per layer the HTTP fault server can't cover.

    TCP   refused       nothing listens on the port
    TLS   silent        accepts TCP, never answers the ClientHello
    TLS   stall         sends 3 bytes of a TLS record header, then nothing
    TLS   garbage       answers the ClientHello with plain HTTP text
    DNS   fake resolver on UDP: ok.test -> 127.0.0.1, missing.test -> NXDOMAIN,
          silent.test -> never replies

Everything binds to 127.0.0.1 on ports picked by the OS.
"""

from __future__ import annotations

import asyncio
import socket
import struct

FOREVER_S = 3600


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def _tls_silent(reader, writer):
    await asyncio.sleep(FOREVER_S)


async def _tls_stall(reader, writer):
    await reader.read(1)
    writer.write(b"\x16\x03\x03")             # start of a handshake record, never finished
    await writer.drain()
    await asyncio.sleep(FOREVER_S)


async def _tls_garbage(reader, writer):
    await reader.read(1)
    writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
    await writer.drain()
    writer.close()


class _FakeDns(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        qid = data[:2]
        i, labels = 12, []
        while data[i]:
            labels.append(data[i + 1:i + 1 + data[i]].decode("ascii"))
            i += data[i] + 1
        question = data[12:i + 5]
        name = ".".join(labels)
        if name == "silent.test":
            return                                # never answer
        if name == "ok.test":
            answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton("127.0.0.1")
            header = qid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
        else:
            answer = b""
            header = qid + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0)   # rcode 3 = NXDOMAIN
        self.transport.sendto(header + question + answer, addr)


class LocalFaults:
    """Starts every extra fault endpoint. Read the ports off the attributes."""

    def __init__(self) -> None:
        self.refused_port = free_port()           # deliberately left closed
        self.tls_silent_port = free_port()
        self.tls_stall_port = free_port()
        self.tls_garbage_port = free_port()
        self.dns_port = free_port()
        self._servers = []
        self._dns = None

    async def __aenter__(self) -> "LocalFaults":
        for handler, port in ((_tls_silent, self.tls_silent_port),
                              (_tls_stall, self.tls_stall_port),
                              (_tls_garbage, self.tls_garbage_port)):
            self._servers.append(await asyncio.start_server(handler, "127.0.0.1", port))
        self._dns, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            _FakeDns, local_addr=("127.0.0.1", self.dns_port))
        return self

    async def __aexit__(self, *exc) -> None:
        self._dns.close()
        for s in self._servers:
            s.close()
            if hasattr(s, "close_clients"):         # Python 3.13+: drop the stalled connections
                s.close_clients()
