"""Execution backends. Both consume the same `Plan`.

ChannelBackend is CSP in the Hoare sense, built on asyncio queues:

    producers --(bounded work channel)--> N workers --(results channel)--> collector

Each worker pulls one job (a probe task plus a sample number), runs it under a
supervisor, and sends the attributed result back. A hung probe holds one
worker. The other workers keep pulling jobs.

ActorBackend is the actor-model version: one actor per probe task, each with a
private mailbox, coordinating only by messages. See the section below.
"""

from __future__ import annotations

import asyncio
import time
from collections import deque
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Protocol

from pyinsa.plan import Plan, ProbeTask
from pyinsa.probes import Progress, execute

SUPERVISOR_TICK_S = 0.05     # how often the supervisor re-reads Progress


class Outcome(str, Enum):
    PASSED = "passed"
    FAILED = "failed"
    TIMED_OUT = "timed out"
    HUNG = "hung, cancelled"


RETRYABLE = {Outcome.TIMED_OUT, Outcome.HUNG}


@dataclass(frozen=True)
class Job:
    task: ProbeTask
    sample: int

    @property
    def label(self) -> str:
        return f"{self.task.probe}#{self.sample}"


@dataclass(frozen=True)
class Result:
    probe: str
    sample: int
    outcome: Outcome
    phase: str
    detail: str
    attempts: int
    worker: int
    started_s: float          # seconds since the run began
    finished_s: float

    @property
    def elapsed_s(self) -> float:
        return self.finished_s - self.started_s


@dataclass(frozen=True)
class Event:
    kind: str                 # "start" | "done"
    worker: int
    job: Job
    at_s: float
    result: Result | None = None


EventSink = Callable[[Event], None]


class Backend(Protocol):
    name: str

    async def run(self, plan: Plan, on_event: EventSink | None = None) -> list[Result]: ...


async def supervise(task: ProbeTask) -> tuple[Outcome, str, str]:
    """Run one attempt and decide what happened to it. Returns (outcome, phase, detail)."""
    prog = Progress()
    attempt = asyncio.create_task(execute(task, prog))
    while True:
        done, _ = await asyncio.wait({attempt}, timeout=SUPERVISOR_TICK_S)
        if done:
            try:
                verdict = attempt.result()
            except Exception as e:
                return Outcome.FAILED, prog.phase, f"unexpected error: {type(e).__name__}: {e}"
            if verdict.passed:
                return Outcome.PASSED, verdict.phase, verdict.detail
            return Outcome.FAILED, verdict.phase, verdict.detail

        now = time.monotonic()
        quiet = now - prog.last_byte_at
        if prog.bytes > 0 and quiet >= task.policy.stall_s:
            detail = (f"peer sent {prog.bytes} bytes, then nothing for "
                      f"{quiet:.1f}s (stall limit {task.policy.stall_s:g}s); cancelled")
            outcome = Outcome.HUNG
        elif now - prog.step_started >= prog.timeout_s:
            if prog.bytes == 0:
                detail = f"no response within {prog.timeout_s:g}s"
            else:
                detail = f"deadline {prog.timeout_s:g}s hit while still receiving ({prog.bytes} bytes)"
            outcome = Outcome.TIMED_OUT
        else:
            continue

        attempt.cancel()
        try:
            await attempt
        except asyncio.CancelledError:
            pass
        return outcome, prog.phase, detail


class ChannelBackend:
    name = "channel"

    def __init__(self, workers: int = 4, queue_size: int | None = None):
        self.workers = workers
        self.queue_size = queue_size or workers

    async def run(self, plan: Plan, on_event: EventSink | None = None) -> list[Result]:
        work: asyncio.Queue[Job | None] = asyncio.Queue(maxsize=self.queue_size)
        results: asyncio.Queue[Event] = asyncio.Queue()
        t0 = time.monotonic()

        def clock() -> float:
            return time.monotonic() - t0

        async def produce(task: ProbeTask) -> None:
            for sample in range(1, task.policy.samples + 1):
                await work.put(Job(task, sample))       # blocks when the channel is full
                if sample < task.policy.samples:
                    await asyncio.sleep(task.policy.interval_s)

        async def worker(wid: int) -> None:
            while (job := await work.get()) is not None:
                started = clock()
                await results.put(Event("start", wid, job, started))
                attempts = 0
                while True:
                    attempts += 1
                    outcome, phase, detail = await supervise(job.task)
                    if outcome not in RETRYABLE or attempts > job.task.policy.retries:
                        break
                finished = clock()
                result = Result(job.task.probe, job.sample, outcome, phase, detail,
                                attempts, wid, started, finished)
                await results.put(Event("done", wid, job, finished, result))

        async def feed() -> None:
            await asyncio.gather(*(produce(t) for t in plan.tasks))
            for _ in range(self.workers):
                await work.put(None)                    # one poison pill per worker

        pool = [asyncio.create_task(worker(i + 1)) for i in range(self.workers)]
        feeder = asyncio.create_task(feed())
        expected = sum(t.policy.samples for t in plan.tasks)
        collected: list[Result] = []
        while len(collected) < expected:
            event = await results.get()
            if on_event is not None:
                on_event(event)
            if event.result is not None:
                collected.append(event.result)
        await feeder
        await asyncio.gather(*pool)
        return collected


# ---------------------------------------------------------------------------
# Actor backend (Hewitt/Agha style)
#
# Every actor owns a private mailbox and handles one message at a time. Actors
# share no state. They only send each other messages, and sending never blocks.
#
#   ProbeActor (one per probe task) --Acquire--> SlotActor --Grant--> ProbeActor
#   ProbeActor --start/done Event--> collector mailbox (the run() coroutine)
#   ProbeActor --Release--> SlotActor
#
# SlotActor hands out the same worker budget the channel backend has, so the
# two backends can be compared with the same concurrency. Attempts are judged
# by the same supervise() function, so outcomes mean the same thing in both.
# ---------------------------------------------------------------------------

class Actor:
    def __init__(self) -> None:
        self.mailbox: asyncio.Queue = asyncio.Queue()    # unbounded: send never blocks

    def send(self, msg: object) -> None:
        self.mailbox.put_nowait(msg)

    async def receive(self) -> object:
        return await self.mailbox.get()


@dataclass(frozen=True)
class Acquire:
    reply_to: Actor


@dataclass(frozen=True)
class Grant:
    slot: int


@dataclass(frozen=True)
class Release:
    slot: int


@dataclass(frozen=True)
class RunSample:
    sample: int


@dataclass(frozen=True)
class Crashed:
    probe: str
    error: BaseException


STOP = object()


class SlotActor(Actor):
    """Owns the worker budget. Nobody else can touch the free list."""

    def __init__(self, slots: int) -> None:
        super().__init__()
        self.free = list(range(1, slots + 1))
        self.waiting: deque[Actor] = deque()

    async def loop(self) -> None:
        while (msg := await self.receive()) is not STOP:
            if isinstance(msg, Acquire):
                if self.free:
                    msg.reply_to.send(Grant(self.free.pop(0)))
                else:
                    self.waiting.append(msg.reply_to)    # answered later, on a Release
            elif isinstance(msg, Release):
                if self.waiting:
                    self.waiting.popleft().send(Grant(msg.slot))
                else:
                    self.free.append(msg.slot)
                    self.free.sort()


class ProbeActor(Actor):
    """Runs every sample of one probe task, one sample at a time."""

    def __init__(self, task: ProbeTask, slots: SlotActor, collector: Actor,
                 clock: Callable[[], float]) -> None:
        super().__init__()
        self.task, self.slots, self.collector, self.clock = task, slots, collector, clock

    async def loop(self) -> None:
        try:
            self.send(RunSample(1))
            samples = self.task.policy.samples
            while True:
                msg = await self.receive()
                assert isinstance(msg, RunSample), msg
                requested = time.monotonic()
                await self.run_sample(msg.sample)
                if msg.sample == samples:
                    return
                # next sample one interval after this one was requested
                wait = max(0.0, self.task.policy.interval_s - (time.monotonic() - requested))
                asyncio.get_running_loop().call_later(wait, self.send, RunSample(msg.sample + 1))
        except Exception as e:                   # let it crash, but tell the collector
            self.collector.send(Crashed(self.task.probe, e))

    async def run_sample(self, sample: int) -> None:
        job = Job(self.task, sample)
        self.slots.send(Acquire(reply_to=self))
        grant = await self.receive()             # the only message that can arrive now
        assert isinstance(grant, Grant), grant
        started = self.clock()
        self.collector.send(Event("start", grant.slot, job, started))
        attempts = 0
        while True:
            attempts += 1
            outcome, phase, detail = await supervise(self.task)
            if outcome not in RETRYABLE or attempts > self.task.policy.retries:
                break
        finished = self.clock()
        result = Result(self.task.probe, sample, outcome, phase, detail,
                        attempts, grant.slot, started, finished)
        self.slots.send(Release(grant.slot))
        self.collector.send(Event("done", grant.slot, job, finished, result))


class ActorBackend:
    """One actor per probe task. Coordination happens only through messages."""
    name = "actor"

    def __init__(self, workers: int = 4):
        self.workers = workers

    async def run(self, plan: Plan, on_event: EventSink | None = None) -> list[Result]:
        t0 = time.monotonic()

        def clock() -> float:
            return time.monotonic() - t0

        collector = Actor()
        slots = SlotActor(self.workers)
        probes = [ProbeActor(t, slots, collector, clock) for t in plan.tasks]
        running = [asyncio.create_task(slots.loop())]
        running += [asyncio.create_task(p.loop()) for p in probes]

        expected = sum(t.policy.samples for t in plan.tasks)
        collected: list[Result] = []
        try:
            while len(collected) < expected:
                msg = await collector.receive()
                if isinstance(msg, Crashed):
                    raise RuntimeError(f"probe actor {msg.probe} crashed: {msg.error!r}") from msg.error
                assert isinstance(msg, Event)
                if on_event is not None:
                    on_event(msg)
                if msg.result is not None:
                    collected.append(msg.result)
        finally:
            slots.send(STOP)
            for t in running[1:]:
                t.cancel()
            await asyncio.gather(*running, return_exceptions=True)
        return collected


BACKENDS = {"channel": ChannelBackend, "actor": ActorBackend}
