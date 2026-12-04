"""Static type checker.

The type language:

    Type      = Target | Resolver | Policy | Probe
              | Assertion[L] | Result[L]          L in {DNS, TCP, TLS, HTTP}

Each probe step runs at one protocol layer L and produces a Result[L]. An
assertion has type Assertion[L] and can only be applied to a Result[L].
`latency` is the one polymorphic assertion: it is Assertion[L] for every L.

So `dns resolve ... expect status 200` is rejected before anything runs:
`status` is Assertion[HTTP] and a dns step produces Result[DNS].

The checker walks the whole program and collects every error instead of
stopping at the first one.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass
from enum import Enum

from pyinsa import ast
from pyinsa.errors import Diagnostic, Pos, PyinsaError


class Layer(Enum):
    DNS = "dns"
    TCP = "tcp"
    TLS = "tls"
    HTTP = "http"

    def __str__(self) -> str:
        return self.name

    @property
    def article(self) -> str:
        return "an" if self is Layer.HTTP else "a"   # "an HTTP", "a TLS"


class Kind(Enum):
    """Types of declarations (the nominal part of the type language)."""
    TARGET = "Target"
    RESOLVER = "Resolver"
    POLICY = "Policy"
    PROBE = "Probe"

    def __str__(self) -> str:
        return self.value


# What each value slot accepts. Checked by `_check_value`.
PORT, DURATION, STRING, COUNT, RECORD, RCODE, TLS_VERSION, STATUS = (
    "port", "duration", "string", "count", "record", "rcode", "tls-version", "status")

# (layer, action) -> allowed options and their value types
STEPS: dict[tuple[Layer, str], dict[str, str]] = {
    (Layer.DNS, "resolve"): {"record": RECORD, "timeout": DURATION},
    (Layer.TCP, "connect"): {"port": PORT, "timeout": DURATION},
    (Layer.TLS, "handshake"): {"timeout": DURATION},
    (Layer.HTTP, "get"): {"path": STRING, "timeout": DURATION},
}

# assertion name -> (layer it is valid at, or None for every layer, value type)
ASSERTIONS: dict[str, tuple[Layer | None, str]] = {
    "rcode": (Layer.DNS, RCODE),
    "answer": (Layer.DNS, STRING),
    "sni": (Layer.TLS, STRING),
    "version": (Layer.TLS, TLS_VERSION),
    "status": (Layer.HTTP, STATUS),
    "contains": (Layer.HTTP, STRING),
    "latency": (None, DURATION),
}

POLICY_SETTINGS = {"samples": COUNT, "interval": DURATION, "retries": COUNT,
                   "timeout": DURATION, "stall": DURATION}

RECORDS = {"A", "AAAA", "CNAME", "MX", "NS", "TXT"}
RCODES = {"NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED"}
TLS_VERSIONS = {"TLS1.2", "TLS1.3"}

_DURATION = re.compile(r"(\d+)(ms|s|m|h)")
_UNIT_SECONDS = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0}


def duration_seconds(raw: str) -> float | None:
    m = _DURATION.fullmatch(raw)
    if not m:
        return None
    return int(m.group(1)) * _UNIT_SECONDS[m.group(2)]


def assertion_type(name: str) -> str:
    layer, _ = ASSERTIONS[name]
    return f"Assertion[{layer if layer else 'L'}]"


@dataclass(frozen=True)
class Checked:
    """A program that passed the checker, with its symbol table."""
    program: ast.Program
    symbols: dict[str, ast.Decl]

    def lookup(self, name: str) -> ast.Decl:
        return self.symbols[name]


_KIND_OF = {ast.TargetDecl: Kind.TARGET, ast.ResolverDecl: Kind.RESOLVER,
            ast.PolicyDecl: Kind.POLICY, ast.ProbeDecl: Kind.PROBE}


class Checker:
    def __init__(self, program: ast.Program):
        self.program = program
        self.symbols: dict[str, ast.Decl] = {}
        self.errors: list[Diagnostic] = []

    def error(self, pos: Pos, message: str, width: int = 1, *notes: str) -> None:
        self.errors.append(Diagnostic(pos, message, width, tuple(n for n in notes if n)))

    def check(self) -> Checked:
        self.collect_declarations()
        for decl in self.program.decls:
            if isinstance(decl, ast.TargetDecl):
                if not decl.host.value:
                    self.error(decl.host.pos, "target host must not be empty", 2)
            elif isinstance(decl, ast.PolicyDecl):
                self.check_policy(decl)
            elif isinstance(decl, ast.ProbeDecl):
                self.check_probe(decl)
        if self.errors:
            raise PyinsaError(self.errors)
        return Checked(self.program, dict(self.symbols))

    # ---- pass 1: one namespace for every declaration ----------------------

    def collect_declarations(self) -> None:
        for decl in self.program.decls:
            first = self.symbols.get(decl.name)
            if first is not None:
                self.error(decl.pos, f"duplicate declaration of '{decl.name}'",
                           len(type(decl).__name__) - 4,
                           f"'{decl.name}' was first declared as a {_KIND_OF[type(first)]} at {first.pos}")
            else:
                self.symbols[decl.name] = decl

    # ---- references --------------------------------------------------------

    def resolve(self, ref: ast.Ref, expected: Kind, role: str) -> ast.Decl | None:
        decl = self.symbols.get(ref.name)
        if decl is None:
            candidates = [n for n, d in self.symbols.items() if _KIND_OF[type(d)] is expected]
            close = difflib.get_close_matches(ref.name, candidates, n=1)
            self.error(ref.pos, f"undefined {expected.value.lower()} '{ref.name}'", len(ref.name),
                       f"did you mean '{close[0]}'?" if close else "",
                       f"{role} must name a declared {expected}")
            return None
        actual = _KIND_OF[type(decl)]
        if actual is not expected:
            self.error(ref.pos, f"type mismatch: '{ref.name}' is a {actual}, but {role} "
                                f"expects a {expected}", len(ref.name),
                       f"'{ref.name}' is declared as a {actual} at {decl.pos}")
            return None
        return decl

    # ---- values ------------------------------------------------------------

    def check_value(self, value: ast.Literal, want: str, what: str) -> None:
        def bad(msg: str, *notes: str) -> None:
            self.error(value.pos, msg, len(str(value)), *notes)

        if want == DURATION:
            if not isinstance(value, ast.DurationLit):
                bad(f"{what} expects a duration, found {value}", "durations look like 250ms, 5s, 2m, 1h")
            elif duration_seconds(value.raw) is None:
                bad(f"malformed duration '{value.raw}'", "valid units are ms, s, m, h (e.g. 5s)")
            elif duration_seconds(value.raw) == 0:
                bad(f"{what} must be greater than zero")
        elif want == PORT:
            if not isinstance(value, ast.IntLit):
                bad(f"{what} expects a port number, found {value}")
            elif not 1 <= value.value <= 65535:
                bad(f"port {value.value} is out of range", "ports are 1..65535")
        elif want == STATUS:
            if not isinstance(value, ast.IntLit):
                bad(f"{what} expects an HTTP status code, found {value}")
            elif not 100 <= value.value <= 599:
                bad(f"HTTP status {value.value} is out of range", "status codes are 100..599")
        elif want == COUNT:
            if not isinstance(value, ast.IntLit):
                bad(f"{what} expects a whole number, found {value}")
        elif want == STRING:
            if not isinstance(value, ast.StrLit):
                bad(f"{what} expects a string, found {value}")
        else:
            allowed = {RECORD: RECORDS, RCODE: RCODES, TLS_VERSION: TLS_VERSIONS}[want]
            if not isinstance(value, ast.IdentLit) or value.name not in allowed:
                bad(f"{what} expects one of {', '.join(sorted(allowed))}, found {value}")

    # ---- declarations ------------------------------------------------------

    def check_policy(self, policy: ast.PolicyDecl) -> None:
        seen: set[str] = set()
        for s in policy.settings:
            if s.key in seen:
                self.error(s.pos, f"setting '{s.key}' given twice in policy '{policy.name}'", len(s.key))
            seen.add(s.key)
            want = POLICY_SETTINGS.get(s.key)
            if want is None:
                close = difflib.get_close_matches(s.key, POLICY_SETTINGS, n=1)
                self.error(s.pos, f"unknown policy setting '{s.key}'", len(s.key),
                           f"did you mean '{close[0]}'?" if close else "",
                           f"settings are: {', '.join(POLICY_SETTINGS)}")
                continue
            self.check_value(s.value, want, f"'{s.key}'")
            if s.key == "samples" and isinstance(s.value, ast.IntLit) and s.value.value < 1:
                self.error(s.value.pos, "'samples' must be at least 1", len(str(s.value)))

    def check_probe(self, probe: ast.ProbeDecl) -> None:
        self.resolve(probe.target, Kind.TARGET, f"'on' in probe '{probe.name}'")
        if probe.resolver:
            self.resolve(probe.resolver, Kind.RESOLVER, f"'via' in probe '{probe.name}'")
        if probe.policy:
            self.resolve(probe.policy, Kind.POLICY, f"'with' in probe '{probe.name}'")
        elif "default" in self.symbols and not isinstance(self.symbols["default"], ast.PolicyDecl):
            self.error(probe.pos, f"probe '{probe.name}' would use 'default' as its policy, "
                                  f"but 'default' is a {_KIND_OF[type(self.symbols['default'])]}", 5)
        if not probe.steps:
            self.error(probe.pos, f"probe '{probe.name}' has no steps", 5)

        connected = False       # has a `tcp connect` happened earlier in this probe?
        for step in probe.steps:
            layer = Layer(step.layer)
            if layer is Layer.TCP:
                connected = True
            elif layer in (Layer.TLS, Layer.HTTP) and not connected:
                self.error(step.pos, f"'{step.layer} {step.action}' needs a connection, but no "
                                     f"'tcp connect' comes before it in probe '{probe.name}'",
                           len(step.layer), f"{layer} runs on top of TCP; add 'tcp connect port N' first")
            self.check_step(step, layer)

    def check_step(self, step: ast.Step, layer: Layer) -> None:
        signature = STEPS.get((layer, step.action))
        if signature is None:
            actions = [a for (l, a) in STEPS if l is layer]
            self.error(step.pos, f"unknown {layer} action '{step.action}'", len(step.layer),
                       f"{layer} steps support: {', '.join(actions)}")
            return
        seen: set[str] = set()
        for opt in step.options:
            if opt.key in seen:
                self.error(opt.pos, f"option '{opt.key}' given twice", len(opt.key))
            seen.add(opt.key)
            want = signature.get(opt.key)
            if want is None:
                close = difflib.get_close_matches(opt.key, signature, n=1)
                self.error(opt.pos, f"'{step.layer} {step.action}' has no option '{opt.key}'",
                           len(opt.key), f"did you mean '{close[0]}'?" if close else "",
                           f"options are: {', '.join(signature)}")
                continue
            self.check_value(opt.value, want, f"'{opt.key}'")
        if layer is Layer.TCP and "port" not in seen:
            self.error(step.pos, "'tcp connect' needs a port", 3, "write e.g. 'tcp connect port 443'")
        for exp in step.expects:
            self.check_assertion(exp, layer, step)

    def check_assertion(self, exp: ast.Expect, layer: Layer, step: ast.Step) -> None:
        entry = ASSERTIONS.get(exp.kind)
        if entry is None:
            close = difflib.get_close_matches(exp.kind, ASSERTIONS, n=1)
            self.error(exp.pos, f"unknown assertion '{exp.kind}'", len(exp.kind),
                       f"did you mean '{close[0]}'?" if close else "",
                       f"assertions are: {', '.join(ASSERTIONS)}")
            return
        valid_at, want = entry
        if valid_at is not None and valid_at is not layer:
            self.error(exp.pos, f"layer mismatch: '{exp.kind}' is {valid_at.article} {valid_at} assertion, "
                                f"but '{step.layer} {step.action}' is {layer.article} {layer} step",
                       len(exp.kind),
                       f"'{exp.kind}' has type {assertion_type(exp.kind)}; this step produces "
                       f"Result[{layer}]",
                       f"'{exp.kind}' belongs on {valid_at.article} {valid_at} step, e.g. "
                       f"'{_example_step(valid_at)} expect {exp.kind} ...'")
            return
        self.check_value(exp.value, want, f"'{exp.kind}'")


def _example_step(layer: Layer) -> str:
    return next(f"{l.value} {a}" for (l, a) in STEPS if l is layer)


def check(program: ast.Program) -> Checked:
    return Checker(program).check()
