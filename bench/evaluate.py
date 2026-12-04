"""Evaluation: every fault at every layer, on both backends, repeated.

    python bench/evaluate.py            (writes docs/evaluation.txt too)

Each cell is one probe with `samples` repeats. A cell is stable if every repeat on
both backends got the same outcome. "expected" is what the design says should
happen. If the actual outcome doesn't match, the report marks it as a miss.
"""

from __future__ import annotations

import asyncio
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bench.localfaults import LocalFaults, free_port          # noqa: E402
from pyinsa import probes                                       # noqa: E402
from pyinsa.checker import check                                # noqa: E402
from pyinsa.faultserver import FaultServer                      # noqa: E402
from pyinsa.parser import parse                                 # noqa: E402
from pyinsa.plan import lower                                   # noqa: E402
from pyinsa.runner import ActorBackend, ChannelBackend          # noqa: E402

SAMPLES = 5
STALL = "300ms"

# (layer, fault, expected outcome, probe body). {http}, {refused} etc. are ports.
CELLS = [
    ("dns",  "answers",          "passed",          'on ok_host via fake { dns resolve record A timeout 1s expect rcode NOERROR }'),
    ("dns",  "NXDOMAIN",         "failed",          'on missing_host via fake { dns resolve record A timeout 1s expect rcode NOERROR }'),
    ("dns",  "never replies",    "timed out",       'on silent_host via fake { dns resolve record A timeout 1s expect rcode NOERROR }'),
    ("tcp",  "accepts",          "passed",          'on local { tcp connect port {http} timeout 1s }'),
    ("tcp",  "refused",          "failed",          'on local { tcp connect port {refused} timeout 3s }'),   # see NOTES
    ("tls",  "never answers",    "timed out",       'on local { tcp connect port {tls_silent} tls handshake timeout 1s }'),
    ("tls",  "3 bytes then stall", "hung, cancelled", 'on local { tcp connect port {tls_stall} tls handshake timeout 1s }'),
    ("tls",  "not TLS at all",   "failed",          'on local { tcp connect port {tls_garbage} tls handshake timeout 1s }'),
    ("http", "200",              "passed",          'on local { tcp connect port {http} http get path "/ok" timeout 1s expect status 200 }'),
    ("http", "500",              "failed",          'on local { tcp connect port {http} http get path "/500" timeout 1s expect status 200 }'),
    ("http", "reset",            "failed",          'on local { tcp connect port {http} http get path "/reset" timeout 1s }'),
    ("http", "never answers",    "timed out",       'on local { tcp connect port {http} http get path "/silent" timeout 1s }'),
    ("http", "headers then stall", "hung, cancelled", 'on local { tcp connect port {http} http get path "/hang" timeout 3s }'),
]


def build_spec(ports: dict[str, int]) -> str:
    lines = [
        'target local = host("127.0.0.1")',
        'target ok_host = host("ok.test")',
        'target missing_host = host("missing.test")',
        'target silent_host = host("silent.test")',
        'resolver fake = dns("127.0.0.1")',
        f"policy default {{ samples {SAMPLES}, interval 50ms, retries 0, stall {STALL} }}",
    ]
    for i, (_, _, _, body) in enumerate(CELLS):
        for name, port in ports.items():
            body = body.replace("{" + name + "}", str(port))
        lines.append(f"probe c{i} " + body)
    return "\n".join(lines)


async def run_all():
    http_port = free_port()
    async with FaultServer(port=http_port), LocalFaults() as lf:
        probes.DNS_PORT = lf.dns_port       # point the DNS probe at the fake resolver
        ports = {"http": http_port, "refused": lf.refused_port, "tls_silent": lf.tls_silent_port,
                 "tls_stall": lf.tls_stall_port, "tls_garbage": lf.tls_garbage_port}
        plan = lower(check(parse(build_spec(ports))))
        out = {}
        for backend in (ChannelBackend(workers=4), ActorBackend(workers=4)):
            out[backend.name] = await backend.run(plan)
        return out


def main() -> None:
    results = asyncio.run(run_all())
    rows = []
    for i, (layer, fault, expected, _) in enumerate(CELLS):
        got = {name: Counter(r.outcome.value for r in rs if r.probe == f"c{i}")
               for name, rs in results.items()}
        detail = next(r.detail for r in results["channel"] if r.probe == f"c{i}")
        def show(c: Counter) -> str:
            return " / ".join(f"{o} x{n}" for o, n in c.items())
        observed = set(got["channel"]) | set(got["actor"])
        verdict = "ok" if observed == {expected} else "DIFFERS"
        rows.append((layer, fault, expected, show(got["channel"]), show(got["actor"]), verdict, detail))

    headers = ("LAYER", "FAULT", "EXPECTED", "CHANNEL", "ACTOR", "", "DETAIL (channel, first sample)")
    widths = [max(len(str(r[k])) for r in rows + [headers]) for k in range(len(headers))]
    fmt = lambda r: "  ".join(str(v).ljust(w) for v, w in zip(r, widths)).rstrip()
    lines = [f"evaluation: {len(CELLS)} faults x {SAMPLES} samples x 2 backends, 4 workers, stall {STALL}",
             "", fmt(headers), fmt(["-" * w for w in widths])]
    lines += [fmt(r) for r in rows]
    differs = [r for r in rows if r[5] != "ok"]
    lines += ["", f"{len(rows) - len(differs)} of {len(rows)} cells match the design on both backends, every repeat."]
    lines += ["", "NOTES",
              "- tcp refused uses a 3s timeout. On Windows a connect to a closed localhost port takes",
              "  about 2s to raise ConnectionRefusedError (the OS retries the SYN first). With a 1s",
              "  timeout it was reported as timed out x5 on both backends.",
              "- tls stall is a known limit: the TLS step doesn't count received bytes, so a",
              "  handshake that stalls after a few bytes looks the same as one that never answers."]
    text = "\n".join(lines)
    print(text)
    (ROOT / "docs" / "evaluation.txt").write_text(text + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
