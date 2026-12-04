"""Partial-failure attribution against the local fault server. Uses short stall/timeout values to stay fast.

Every test runs against both backends. They read the same Plan, so they have to agree.
"""

import asyncio
import socket

import pytest

from pyinsa.checker import check
from pyinsa.faultserver import FaultServer
from pyinsa.parser import parse
from pyinsa.plan import lower
from pyinsa.runner import ActorBackend, ChannelBackend, Outcome

BACKENDS = [ChannelBackend, ActorBackend]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def spec(port: int, samples: int = 1) -> str:
    return f"""
target local = host("127.0.0.1")
policy default {{ samples {samples}, interval 50ms, retries 0, stall 300ms }}

probe ok on local      {{ tcp connect port {port}  http get path "/ok" timeout 2s expect status 200 }}
probe server_err on local {{ tcp connect port {port}  http get path "/500" timeout 2s expect status 200 }}
probe reset on local   {{ tcp connect port {port}  http get path "/reset" timeout 2s }}
probe silent on local  {{ tcp connect port {port}  http get path "/silent" timeout 600ms }}
probe hang on local    {{ tcp connect port {port}  http get path "/hang" timeout 3s }}
"""


def run(backend_cls, workers: int = 4, samples: int = 1):
    port = free_port()
    plan = lower(check(parse(spec(port, samples))))
    events = []

    async def go():
        async with FaultServer(port=port):
            return await backend_cls(workers=workers).run(plan, on_event=events.append)

    results = asyncio.run(go())
    return results, events


def by_probe(results):
    return {r.probe: r for r in results}


@pytest.mark.parametrize("backend", BACKENDS)
def test_each_failure_mode_is_attributed_distinctly(backend):
    results = by_probe(run(backend)[0])
    assert results["ok"].outcome is Outcome.PASSED
    assert results["server_err"].outcome is Outcome.FAILED
    assert "expected status 200, got 500" in results["server_err"].detail
    assert results["reset"].outcome is Outcome.FAILED
    assert results["silent"].outcome is Outcome.TIMED_OUT
    assert results["hang"].outcome is Outcome.HUNG


@pytest.mark.parametrize("backend", BACKENDS)
def test_hang_is_cancelled_at_stall_not_at_deadline(backend):
    hang = by_probe(run(backend)[0])["hang"]
    assert hang.phase == "http get"
    assert "then nothing for" in hang.detail
    assert hang.elapsed_s < 1.5          # stall is 300ms, deadline is 3s


@pytest.mark.parametrize("backend", BACKENDS)
def test_timeout_reports_zero_bytes(backend):
    results = by_probe(run(backend)[0])
    assert results["silent"].detail == "no response within 0.6s"


@pytest.mark.parametrize("backend", BACKENDS)
def test_hung_probe_does_not_block_other_workers(backend):
    results = by_probe(run(backend, workers=2)[0])
    hang_done = results["hang"].finished_s
    finished_before = [r for r in results.values() if r.probe != "hang" and r.finished_s < hang_done]
    assert finished_before, "other probes should complete while the hung one is pending"


@pytest.mark.parametrize("backend", BACKENDS)
def test_never_more_jobs_running_than_workers(backend):
    _, events = run(backend, workers=2)
    running = peak = 0
    for e in events:
        running += 1 if e.kind == "start" else -1
        peak = max(peak, running)
    assert peak <= 2


@pytest.mark.parametrize("backend", BACKENDS)
def test_every_sample_is_reported(backend):
    results, _ = run(backend, samples=2)
    assert sorted((r.probe, r.sample) for r in results) == sorted(
        (p, s) for p in ("ok", "server_err", "reset", "silent", "hang") for s in (1, 2))


def test_backends_agree_on_outcomes():
    channel = {(r.probe, r.sample): r.outcome for r in run(ChannelBackend)[0]}
    actor = {(r.probe, r.sample): r.outcome for r in run(ActorBackend)[0]}
    assert channel == actor
