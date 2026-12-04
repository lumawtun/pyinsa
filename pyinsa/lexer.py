"""Hand-written lexer.

Newlines are insignificant: the parser finds step boundaries by looking for a
layer keyword (`dns`, `tcp`, `tls`, `http`), so the token stream stays simple.

A number immediately followed by letters (`5s`, `250ms`, `5x`) lexes as a
DURATION token with its raw unit. The lexer doesn't judge the unit, the type
checker does. That way a bad unit is reported as a typed error rather than a
confusing "unexpected identifier".
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, auto

from pyinsa.errors import Diagnostic, Pos, PyinsaError


class T(Enum):
    IDENT = auto()
    KEYWORD = auto()
    INT = auto()
    DURATION = auto()
    STRING = auto()
    LBRACE = auto()
    RBRACE = auto()
    LPAREN = auto()
    RPAREN = auto()
    EQUALS = auto()
    COMMA = auto()
    EOF = auto()


KEYWORDS = frozenset({
    "target", "resolver", "probe", "policy",
    "on", "via", "with", "expect",
    "host", "dns", "tcp", "tls", "http",
})

PUNCT = {
    "{": T.LBRACE, "}": T.RBRACE, "(": T.LPAREN, ")": T.RPAREN,
    "=": T.EQUALS, ",": T.COMMA,
}


@dataclass(frozen=True)
class Token:
    kind: T
    text: str
    pos: Pos

    @property
    def width(self) -> int:
        return max(1, len(self.text))

    def __str__(self) -> str:
        if self.kind is T.EOF:
            return "end of file"
        if self.kind is T.KEYWORD:
            return f"keyword '{self.text}'"
        return f"{self.kind.name.lower()} '{self.text}'"


def tokenize(source: str) -> list[Token]:
    tokens: list[Token] = []
    errors: list[Diagnostic] = []
    i, line, col = 0, 1, 1
    n = len(source)

    def advance(k: int = 1) -> None:
        nonlocal i, line, col
        for _ in range(k):
            if source[i] == "\n":
                line, col = line + 1, 1
            else:
                col += 1
            i += 1

    while i < n:
        c = source[i]
        if c in " \t\r\n":
            advance()
            continue
        if c == "#":
            while i < n and source[i] != "\n":
                advance()
            continue

        start = Pos(line, col)
        if c in PUNCT:
            tokens.append(Token(PUNCT[c], c, start))
            advance()
        elif c == '"':
            advance()
            buf = []
            while i < n and source[i] not in '"\n':
                if source[i] == "\\" and i + 1 < n:
                    advance()
                    buf.append({"n": "\n", "t": "\t"}.get(source[i], source[i]))
                else:
                    buf.append(source[i])
                advance()
            if i >= n or source[i] != '"':
                errors.append(Diagnostic(start, "unterminated string literal"))
                continue
            advance()
            tokens.append(Token(T.STRING, "".join(buf), start))
        elif c.isdigit():
            j = i
            while j < n and source[j].isdigit():
                j += 1
            k = j
            while k < n and source[k].isalpha():
                k += 1
            text = source[i:k]
            kind = T.DURATION if k > j else T.INT
            tokens.append(Token(kind, text, start))
            advance(k - i)
        elif c.isalpha() or c == "_":
            j = i
            while j < n and (source[j].isalnum() or source[j] in "_-."):
                j += 1
            text = source[i:j]
            kind = T.KEYWORD if text in KEYWORDS else T.IDENT
            tokens.append(Token(kind, text, start))
            advance(j - i)
        else:
            errors.append(Diagnostic(start, f"unexpected character {c!r}"))
            advance()

    if errors:
        raise PyinsaError(errors)
    tokens.append(Token(T.EOF, "", Pos(line, col)))
    return tokens
