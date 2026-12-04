"""Real network probes, one coroutine per protocol step.

Probes never enforce their own deadlines. They report what they are doing
through a `Progress` record, and the supervisor in `runner.py` watches it.
That split is what lets the runner tell two situations apart that ad hoc
scripts usually collapse into one `socket.timeout`:

    timed out   the peer said nothing at all before the step deadline
    hung        the peer started answering, then went silent for `stall_s`
"""

from __future__ import annotations

import asyncio
import random
import socket
import ssl
import struct
import time
from dataclasses import dataclass, field

from pyinsa.plan import PlanStep, ProbeTask

READ_CHUNK = 4096
MAX_RESPONSE = 1 << 20       # stop reading an HTTP response after 1 MiB
DNS_PORT = 53
RECORD_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}
RCODE_NAMES = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}


@dataclass
class Progress:
    """Shared, mutable view of an attempt in flight. Written by the probe, read by the supervisor."""
    phase: str = ""
    step_started: float = 0.0
    timeout_s: float = 0.0
    bytes: int = 0                  # bytes received during the current step
    last_byte_at: float = 0.0

    def begin(self, step: PlanStep) -> None:
        self.phase = f"{step.layer} {step.action}"
        self.step_started = time.monotonic()
        self.timeout_s = step.timeout_s
        self.bytes = 0
        self.last_byte_at = self.step_started

    def received(self, n: int) -> None:
        self.bytes += n
        self.last_byte_at = time.monotonic()


@dataclass(frozen=True)
class Verdict:
    passed: bool
    phase: str
    detail: str
    transport: bool = False         # a network failure (retryable), not a failed assertion


class StepFailed(Exception):
    def __init__(self, detail: str, transport: bool = False):
        super().__init__(detail)
        self.detail = detail
        self.transport = transport


@dataclass
class _Conn:
    reader: asyncio.StreamReader | None = None
    writer: asyncio.StreamWriter | None = None
    port: int = 0
    tls: bool = False
    facts: list[str] = field(default_factory=list)

    def close(self) -> None:
        if self.writer is not None:
            self.writer.close()


# --- assertions ---------------------------------------------------------------

def _check(step: PlanStep, observed: dict[str, object], elapsed: float) -> None:
    for a in step.assertions:
        if a.kind == "latency":
            if elapsed > float(a.value):
                raise StepFailed(f"latency {elapsed * 1000:.0f}ms exceeds {float(a.value) * 1000:.0f}ms")
        elif a.kind == "contains":
            if str(a.value) not in str(observed.get("body", "")):
                raise StepFailed(f"body does not contain {a.value!r}")
        elif a.kind == "answer":
            answers = observed.get("answers", [])
            if a.value not in answers:
                raise StepFailed(f"answer {a.value!r} not in {answers}")
        else:
            got = observed.get(a.kind)
            if got != a.value:
                raise StepFailed(f"expected {a.kind} {a.value}, got {got}")


# --- steps ----------------------------------------------------------------------

async def _tcp_connect(task: ProbeTask, step: PlanStep, conn: _Conn) -> dict[str, object]:
    port = int(step.params["port"])
    try:
        conn.reader, conn.writer = await asyncio.open_connection(task.host, port)
    except ConnectionRefusedError:
        raise StepFailed(f"connection refused by {task.host}:{port}", transport=True)
    except socket.gaierror as e:
        raise StepFailed(f"cannot resolve {task.host}: {e.strerror}", transport=True)
    except OSError as e:
        raise StepFailed(f"connect to {task.host}:{port} failed: {e.strerror or e}", transport=True)
    conn.port = port
    peer = conn.writer.get_extra_info("peername")
    conn.facts.append(f"{peer[0]}:{peer[1]}")
    return {}


async def _tls_handshake(task: ProbeTask, step: PlanStep, conn: _Conn) -> dict[str, object]:
    sni = next((str(a.value) for a in step.assertions if a.kind == "sni"), task.host)
    ctx = ssl.create_default_context()
    assert conn.writer is not None, "checker guarantees tcp connect precedes tls"
    try:
        await conn.writer.start_tls(ctx, server_hostname=sni)
    except ssl.SSLCertVerificationError as e:
        raise StepFailed(f"certificate rejected for sni {sni!r}: {e.verify_message}")
    except (ssl.SSLError, ConnectionError) as e:
        raise StepFailed(f"tls handshake failed: {e}", transport=True)
    obj = conn.writer.get_extra_info("ssl_object")
    conn.tls = True
    conn.facts.append(obj.version())
    return {"sni": obj.server_hostname, "version": obj.version().replace("v", "")}


async def _http_get(task: ProbeTask, step: PlanStep, conn: _Conn, prog: Progress) -> dict[str, object]:
    assert conn.reader is not None and conn.writer is not None
    path = str(step.params.get("path", "/"))
    request = (f"GET {path} HTTP/1.1\r\nHost: {task.host}\r\nUser-Agent: pyinsa/0.1\r\n"
               "Accept-Encoding: identity\r\nConnection: close\r\n\r\n")
    try:
        conn.writer.write(request.encode("ascii"))
        await conn.writer.drain()
        chunks = []
        total = 0
        while total < MAX_RESPONSE and (chunk := await conn.reader.read(READ_CHUNK)):
            prog.received(len(chunk))
            chunks.append(chunk)
            total += len(chunk)
    except ConnectionResetError:
        raise StepFailed(f"connection reset by peer after {prog.bytes} bytes", transport=True)
    except OSError as e:
        raise StepFailed(f"connection error after {prog.bytes} bytes: {e}", transport=True)
    data = b"".join(chunks)[:MAX_RESPONSE]
    if not data:
        raise StepFailed("server closed the connection without responding", transport=True)
    head, _, body = data.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("latin-1")
    parts = status_line.split()
    if len(parts) < 2 or not parts[1].isdigit():
        raise StepFailed(f"malformed status line {status_line!r}")
    conn.facts.append(f"HTTP {parts[1]}")
    return {"status": int(parts[1]), "body": body.decode("latin-1")}


def _dns_query(name: str, record: str) -> tuple[int, bytes]:
    qid = random.randrange(1 << 16)
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # recursion desired
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split(".")) + b"\0"
    return qid, header + qname + struct.pack("!HH", RECORD_TYPES[record], 1)


class _Malformed(Exception):
    pass


def _skip_name(msg: bytes, i: int) -> int:
    while True:
        if i >= len(msg):
            raise _Malformed("name runs past the end of the packet")
        n = msg[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:          # compression pointer
            return i + 2
        i += n + 1


def _parse_dns(msg: bytes) -> dict[str, object]:
    """Parse a DNS reply. Anything truncated or inconsistent becomes a failed step."""
    try:
        return _parse_dns_unchecked(msg)
    except (_Malformed, struct.error, ValueError) as e:
        raise StepFailed(f"malformed DNS reply ({len(msg)} bytes): {e}")


def _parse_dns_unchecked(msg: bytes) -> dict[str, object]:
    if len(msg) < 12:
        raise _Malformed("shorter than a DNS header")
    _, flags, qd, an, _, _ = struct.unpack("!HHHHHH", msg[:12])
    i = 12
    for _ in range(qd):
        i = _skip_name(msg, i) + 4
    answers = []
    for _ in range(an):
        i = _skip_name(msg, i)
        if i + 10 > len(msg):
            raise _Malformed("answer record cut off")
        rtype, _, _, rdlen = struct.unpack("!HHIH", msg[i:i + 10])
        i += 10
        if i + rdlen > len(msg):
            raise _Malformed("answer data runs past the end of the packet")
        rdata = msg[i:i + rdlen]
        if rtype == 1 and rdlen == 4:
            answers.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == 28 and rdlen == 16:
            answers.append(socket.inet_ntop(socket.AF_INET6, rdata))
        i += rdlen
    rcode = flags & 0xF
    return {"rcode": RCODE_NAMES.get(rcode, f"RCODE{rcode}"), "answers": answers}


class _DnsProtocol(asyncio.DatagramProtocol):
    def __init__(self, qid: int, prog: Progress):
        self.qid, self.prog = qid, prog
        self.reply: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()

    def datagram_received(self, data: bytes, addr) -> None:
        if len(data) >= 2 and struct.unpack("!H", data[:2])[0] == self.qid and not self.reply.done():
            self.prog.received(len(data))
            self.reply.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.reply.done():
            self.reply.set_exception(exc)


async def _dns_resolve(task: ProbeTask, step: PlanStep, prog: Progress) -> dict[str, object]:
    record = str(step.params.get("record", "A"))
    if task.resolver is None:
        family = socket.AF_INET6 if record == "AAAA" else socket.AF_INET
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(task.host, None, family=family)
        except socket.gaierror as e:
            rcode = "NXDOMAIN" if e.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -1)) else "SERVFAIL"
            return {"rcode": rcode, "answers": []}
        return {"rcode": "NOERROR", "answers": sorted({info[4][0] for info in infos})}

    qid, query = _dns_query(task.host, record)
    loop = asyncio.get_running_loop()
    transport, proto = await loop.create_datagram_endpoint(
        lambda: _DnsProtocol(qid, prog), remote_addr=(task.resolver, DNS_PORT))
    try:
        transport.sendto(query)
        try:
            reply = await proto.reply
        except OSError as e:
            raise StepFailed(f"resolver {task.resolver} unreachable: {e}", transport=True)
    finally:
        transport.close()
    return _parse_dns(reply)


async def execute(task: ProbeTask, prog: Progress) -> Verdict:
    """Run every step of one attempt in order. Deadlines are the supervisor's job."""
    conn = _Conn()
    try:
        for step in task.steps:
            prog.begin(step)
            started = time.monotonic()
            try:
                if step.layer == "tcp":
                    observed = await _tcp_connect(task, step, conn)
                elif step.layer == "tls":
                    observed = await _tls_handshake(task, step, conn)
                elif step.layer == "http":
                    observed = await _http_get(task, step, conn, prog)
                else:
                    observed = await _dns_resolve(task, step, prog)
                _check(step, observed, time.monotonic() - started)
                if step.layer == "dns":
                    conn.facts.append(f"{observed['rcode']} {','.join(observed['answers'][:2])}".strip())
            except StepFailed as e:
                return Verdict(False, prog.phase, e.detail, e.transport)
            except Exception as e:      # a bug or odd input should fail the step, not crash the run
                return Verdict(False, prog.phase, f"unexpected error: {type(e).__name__}: {e}")
        return Verdict(True, prog.phase, ", ".join(conn.facts))
    finally:
        conn.close()
