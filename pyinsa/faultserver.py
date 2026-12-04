"""A local HTTP server that misbehaves on demand, so failure cases can be reproduced.

    /ok      200, full response, close
    /500     500, full response, close
    /hang    sends a status line and one header, then stalls forever
    /silent  accepts the request and never sends a byte
    /reset   closes with a TCP RST (SO_LINGER 0)
"""

from __future__ import annotations

import asyncio
import socket
import struct

FOREVER_S = 3600


def _response(status: str, body: str) -> bytes:
    return (f"HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n{body}").encode("ascii")


class FaultServer:
    def __init__(self, host: str = "127.0.0.1", port: int = 8099):
        self.host, self.port = host, port
        self._server: asyncio.Server | None = None
        self._handlers: set[asyncio.Task] = set()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        assert task is not None
        self._handlers.add(task)
        try:
            request = await reader.readuntil(b"\r\n\r\n")
            path = request.split(b" ", 2)[1].decode("ascii", "replace")
            if path == "/ok":
                writer.write(_response("200 OK", "ok\n"))
            elif path == "/500":
                writer.write(_response("500 Internal Server Error", "boom\n"))
            elif path == "/hang":
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n")
                await writer.drain()
                await asyncio.sleep(FOREVER_S)
            elif path == "/silent":
                await asyncio.sleep(FOREVER_S)
            elif path == "/reset":
                sock = writer.get_extra_info("socket")
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            else:
                writer.write(_response("404 Not Found", "no such fault\n"))
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()
            self._handlers.discard(task)

    async def __aenter__(self) -> "FaultServer":
        self._server = await asyncio.start_server(self._handle, self.host, self.port)
        return self

    async def __aexit__(self, *exc) -> None:
        assert self._server is not None
        self._server.close()
        for t in list(self._handlers):
            t.cancel()
        await asyncio.gather(*self._handlers, return_exceptions=True)
        await self._server.wait_closed()

    async def serve_forever(self) -> None:
        async with self:
            print(f"fault server listening on http://{self.host}:{self.port} "
                  "(/ok /500 /hang /silent /reset)")
            await asyncio.Event().wait()
