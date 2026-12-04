"""Abstract syntax tree, as algebraic data types.

`Literal` and `Decl` are sum types (unions of frozen dataclasses), and each
dataclass is a product type. Every node keeps the `Pos` of its first token so
later stages can point at the exact source location.

The parser is deliberately untyped about meaning: `tcp connect port 443` and
`dns resolve port 443` both parse. Deciding which combinations make sense is
the type checker's job.
"""

from __future__ import annotations

from dataclasses import dataclass, fields, is_dataclass
from typing import Union

from pyinsa.errors import Pos


# ---- literals --------------------------------------------------------------

@dataclass(frozen=True)
class IntLit:
    value: int
    pos: Pos

    def __str__(self) -> str:
        return str(self.value)


@dataclass(frozen=True)
class StrLit:
    value: str
    pos: Pos

    def __str__(self) -> str:
        return f'"{self.value}"'


@dataclass(frozen=True)
class DurationLit:
    raw: str        # e.g. "5s", "250ms", or a malformed "5x"
    pos: Pos

    def __str__(self) -> str:
        return self.raw


@dataclass(frozen=True)
class IdentLit:
    name: str       # bare words used as values: `record A`, `rcode NOERROR`
    pos: Pos

    def __str__(self) -> str:
        return self.name


Literal = Union[IntLit, StrLit, DurationLit, IdentLit]


# ---- declarations ----------------------------------------------------------

@dataclass(frozen=True)
class Ref:
    name: str
    pos: Pos


@dataclass(frozen=True)
class TargetDecl:
    name: str
    host: StrLit
    pos: Pos


@dataclass(frozen=True)
class ResolverDecl:
    name: str
    address: StrLit
    pos: Pos


@dataclass(frozen=True)
class Setting:
    key: str
    value: Literal
    pos: Pos


@dataclass(frozen=True)
class PolicyDecl:
    name: str
    settings: tuple[Setting, ...]
    pos: Pos


@dataclass(frozen=True)
class Option:
    key: str
    value: Literal
    pos: Pos


@dataclass(frozen=True)
class Expect:
    kind: str
    value: Literal
    pos: Pos        # position of the assertion name, not the `expect` keyword


@dataclass(frozen=True)
class Step:
    layer: str      # "dns" | "tcp" | "tls" | "http" (still a string here)
    action: str
    options: tuple[Option, ...]
    expects: tuple[Expect, ...]
    pos: Pos


@dataclass(frozen=True)
class ProbeDecl:
    name: str
    target: Ref
    resolver: Ref | None
    policy: Ref | None
    steps: tuple[Step, ...]
    pos: Pos


Decl = Union[TargetDecl, ResolverDecl, PolicyDecl, ProbeDecl]


@dataclass(frozen=True)
class Program:
    decls: tuple[Decl, ...]


# ---- pretty printer --------------------------------------------------------

def pretty(node: object, indent: int = 0) -> str:
    """Indented tree dump. Positions are shown as @line:col."""
    pad = "  " * indent
    if isinstance(node, (IntLit, StrLit, DurationLit, IdentLit)):
        return f"{pad}{type(node).__name__}({node}) @{node.pos}"
    if isinstance(node, Ref):
        return f"{pad}Ref({node.name}) @{node.pos}"
    if is_dataclass(node):
        pos = getattr(node, "pos", None)
        head = f"{pad}{type(node).__name__}" + (f" @{pos}" if pos else "")
        lines = [head]
        for f in fields(node):
            if f.name == "pos":
                continue
            value = getattr(node, f.name)
            if isinstance(value, tuple):
                if not value:
                    lines.append(f"{pad}  {f.name}: []")
                    continue
                lines.append(f"{pad}  {f.name}:")
                lines.extend(pretty(v, indent + 2) for v in value)
            elif is_dataclass(value):
                lines.append(f"{pad}  {f.name}:")
                lines.append(pretty(value, indent + 2))
            else:
                lines.append(f"{pad}  {f.name}: {value!r}")
        return "\n".join(lines)
    return f"{pad}{node!r}"
