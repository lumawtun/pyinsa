"""Diagnostics shared by every compiler stage.

All stages report problems as `Diagnostic`s carrying a source position, so the
CLI can render them the same way a real compiler does:

    examples/bad_layer.pyn:7:31: error: layer mismatch: ...
          dns resolve record A expect status 200
                                      ^^^^^^
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, order=True)
class Pos:
    line: int
    col: int

    def __str__(self) -> str:
        return f"{self.line}:{self.col}"


@dataclass(frozen=True)
class Diagnostic:
    pos: Pos
    message: str
    width: int = 1
    notes: tuple[str, ...] = field(default=())

    def render(self, filename: str, source: str) -> str:
        lines = source.splitlines()
        out = [f"{filename}:{self.pos}: error: {self.message}"]
        if 1 <= self.pos.line <= len(lines):
            text = lines[self.pos.line - 1]
            out.append(f"    {text}")
            out.append("    " + " " * (self.pos.col - 1) + "^" * max(1, self.width))
        for note in self.notes:
            out.append(f"  note: {note}")
        return "\n".join(out)


class PyinsaError(Exception):
    """Raised when a stage fails. Carries one or more diagnostics."""

    def __init__(self, diagnostics: list[Diagnostic]):
        self.diagnostics = sorted(diagnostics, key=lambda d: d.pos)
        super().__init__("; ".join(f"{d.pos}: {d.message}" for d in self.diagnostics))

    def render(self, filename: str, source: str) -> str:
        body = "\n\n".join(d.render(filename, source) for d in self.diagnostics)
        n = len(self.diagnostics)
        return f"{body}\n\n{n} error{'s' if n != 1 else ''} found"
