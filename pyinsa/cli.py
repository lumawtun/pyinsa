"""Command-line entry point: `pyinsa <command> FILE`."""

from __future__ import annotations

import argparse
import asyncio
import sys
from collections import Counter
from dataclasses import replace
from pathlib import Path

from pyinsa import ast
from pyinsa.checker import check
from pyinsa.errors import PyinsaError
from pyinsa.faultserver import FaultServer
from pyinsa.parser import parse
from pyinsa.plan import Plan, lower
from pyinsa.runner import BACKENDS, Event, Outcome, Result


def _load(path: str) -> tuple[str, str]:
    return path, Path(path).read_text(encoding="utf-8")


def cmd_parse(args: argparse.Namespace) -> int:
    name, source = _load(args.file)
    try:
        program = parse(source)
    except PyinsaError as e:
        print(e.render(name, source), file=sys.stderr)
        return 1
    print(ast.pretty(program))
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    name, source = _load(args.file)
    try:
        checked = check(parse(source))
    except PyinsaError as e:
        print(e.render(name, source), file=sys.stderr)
        return 1
    probes = sum(isinstance(d, ast.ProbeDecl) for d in checked.program.decls)
    print(f"{name}: ok ({len(checked.symbols)} declarations, {probes} probes)")
    return 0


def cmd_plan(args: argparse.Namespace) -> int:
    name, source = _load(args.file)
    try:
        plan = lower(check(parse(source)))
    except PyinsaError as e:
        print(e.render(name, source), file=sys.stderr)
        return 1
    print(plan.to_json())
    return 0


def _print_event(event: Event) -> None:
    if event.kind == "start":
        print(f"[+{event.at_s:6.2f}s] worker {event.worker}  start  {event.job.label}", flush=True)
    else:
        assert event.result is not None
        print(f"[+{event.at_s:6.2f}s] worker {event.worker}  done   {event.job.label:<18} "
              f"{event.result.outcome.value}", flush=True)


def _print_table(results: list[Result]) -> None:
    headers = ("PROBE", "OUTCOME", "PHASE", "TIME", "TRIES", "DETAIL")
    rows = [(f"{r.probe}#{r.sample}", r.outcome.value.upper(), r.phase, f"{r.elapsed_s:.2f}s",
             str(r.attempts), r.detail) for r in sorted(results, key=lambda r: r.finished_s)]
    widths = [max(len(h), *(len(row[i]) for row in rows)) for i, h in enumerate(headers[:-1])]
    line = lambda cells: "  ".join(c.ljust(w) for c, w in zip(cells, widths)) + "  " + cells[-1]
    print(line(headers))
    print(line(tuple("-" * w for w in widths) + ("-" * 6,)))
    for row in rows:
        print(line(row))


async def _run(plan: Plan, backend, fault_port: int | None) -> list[Result]:
    if fault_port is None:
        return await backend.run(plan, on_event=_print_event)
    async with FaultServer(port=fault_port):
        return await backend.run(plan, on_event=_print_event)


def cmd_run(args: argparse.Namespace) -> int:
    name, source = _load(args.file)
    try:
        plan = lower(check(parse(source)))
    except PyinsaError as e:
        print(e.render(name, source), file=sys.stderr)
        return 1
    if args.once:
        plan = Plan(tuple(replace(t, policy=replace(t.policy, samples=1)) for t in plan.tasks))
    backend = BACKENDS[args.backend](workers=args.workers)
    jobs = sum(t.policy.samples for t in plan.tasks)
    print(f"backend: {backend.name}  workers: {args.workers}  tasks: {len(plan.tasks)}  jobs: {jobs}"
          + (f"  fault server: 127.0.0.1:{args.fault_port}" if args.fault_port else ""))
    try:
        results = asyncio.run(_run(plan, backend, args.fault_port))
    except NotImplementedError as e:
        print(f"pyinsa: {e}", file=sys.stderr)
        return 2
    print()
    _print_table(results)
    counts = Counter(r.outcome for r in results)
    print("\n" + ", ".join(f"{counts[o]} {o.value}" for o in Outcome))
    return 0 if counts[Outcome.PASSED] == len(results) else 3


def cmd_faultserver(args: argparse.Namespace) -> int:
    try:
        asyncio.run(FaultServer(port=args.port).serve_forever())
    except KeyboardInterrupt:
        pass
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pyinsa", description="Pyinsa measurement language")
    sub = p.add_subparsers(dest="command", required=True)

    for cmd, func, help_ in [
        ("parse", cmd_parse, "parse a spec and print its AST"),
        ("check", cmd_check, "parse and type-check a spec"),
        ("plan", cmd_plan, "lower a checked spec and print the execution plan as JSON"),
    ]:
        sp = sub.add_parser(cmd, help=help_)
        sp.add_argument("file")
        sp.set_defaults(func=func)

    run = sub.add_parser("run", help="check, lower and execute a spec")
    run.add_argument("file")
    run.add_argument("--backend", choices=sorted(BACKENDS), default="channel")
    run.add_argument("--workers", type=int, default=4)
    run.add_argument("--once", action="store_true", help="force samples=1 for every probe")
    run.add_argument("--fault-server", dest="fault_port", type=int, metavar="PORT",
                     help="start the local fault server on PORT for the duration of the run")
    run.set_defaults(func=cmd_run)

    fs = sub.add_parser("faultserver", help="run the local misbehaving HTTP server")
    fs.add_argument("--port", type=int, default=8099)
    fs.set_defaults(func=cmd_faultserver)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
