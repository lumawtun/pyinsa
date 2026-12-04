"""Lowering: checked AST -> execution plan.

The plan is plain, frozen data with every reference resolved and every
duration converted to seconds. Nothing in it points back at the AST, so both
backends (channel and actor) can consume it without knowing the
surface language exists.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass

from pyinsa import ast
from pyinsa.checker import Checked, duration_seconds

DEFAULT_SAMPLES = 1
DEFAULT_INTERVAL_S = 1.0
DEFAULT_RETRIES = 0
DEFAULT_TIMEOUT_S = 5.0   # per step, when neither the step nor the policy sets one
DEFAULT_STALL_S = 2.0     # how long a peer may go quiet mid-response before we call it hung


@dataclass(frozen=True)
class PlanAssertion:
    kind: str                       # "status", "rcode", "latency", ...
    value: int | float | str        # durations already in seconds


@dataclass(frozen=True)
class PlanStep:
    layer: str                      # "dns" | "tcp" | "tls" | "http"
    action: str
    params: dict[str, int | str]    # port / path / record
    timeout_s: float
    assertions: tuple[PlanAssertion, ...]


@dataclass(frozen=True)
class PlanPolicy:
    samples: int
    interval_s: float
    retries: int
    stall_s: float


@dataclass(frozen=True)
class ProbeTask:
    probe: str
    target: str
    host: str
    resolver: str | None            # resolver address, None = system resolver
    policy: PlanPolicy
    steps: tuple[PlanStep, ...]


@dataclass(frozen=True)
class Plan:
    tasks: tuple[ProbeTask, ...]

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)


def _value(lit: ast.Literal) -> int | float | str:
    if isinstance(lit, ast.IntLit):
        return lit.value
    if isinstance(lit, ast.StrLit):
        return lit.value
    if isinstance(lit, ast.IdentLit):
        return lit.name
    seconds = duration_seconds(lit.raw)
    assert seconds is not None, "checker guarantees well-formed durations"
    return seconds


def _policy(decl: ast.PolicyDecl | None) -> tuple[PlanPolicy, float]:
    s = {st.key: _value(st.value) for st in decl.settings} if decl else {}
    policy = PlanPolicy(
        samples=int(s.get("samples", DEFAULT_SAMPLES)),
        interval_s=float(s.get("interval", DEFAULT_INTERVAL_S)),
        retries=int(s.get("retries", DEFAULT_RETRIES)),
        stall_s=float(s.get("stall", DEFAULT_STALL_S)),
    )
    return policy, float(s.get("timeout", DEFAULT_TIMEOUT_S))


def _step(step: ast.Step, default_timeout: float) -> PlanStep:
    opts = {o.key: _value(o.value) for o in step.options}
    timeout = float(opts.pop("timeout", default_timeout))
    return PlanStep(
        layer=step.layer,
        action=step.action,
        params=opts,
        timeout_s=timeout,
        assertions=tuple(PlanAssertion(e.kind, _value(e.value)) for e in step.expects),
    )


def lower(checked: Checked) -> Plan:
    tasks = []
    for decl in checked.program.decls:
        if not isinstance(decl, ast.ProbeDecl):
            continue
        target = checked.lookup(decl.target.name)
        assert isinstance(target, ast.TargetDecl)

        resolver = None
        if decl.resolver is not None:
            r = checked.lookup(decl.resolver.name)
            assert isinstance(r, ast.ResolverDecl)
            resolver = r.address.value

        # Explicit `with`, else a policy named `default`, else built-in defaults.
        policy_decl = None
        if decl.policy is not None:
            policy_decl = checked.lookup(decl.policy.name)
        elif isinstance(checked.symbols.get("default"), ast.PolicyDecl):
            policy_decl = checked.symbols["default"]
        policy, default_timeout = _policy(policy_decl)

        tasks.append(ProbeTask(
            probe=decl.name,
            target=target.name,
            host=target.host.value,
            resolver=resolver,
            policy=policy,
            steps=tuple(_step(s, default_timeout) for s in decl.steps),
        ))
    return Plan(tuple(tasks))
