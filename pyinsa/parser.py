"""Recursive descent parser.

Grammar (EBNF). Newlines are not tokens. A step ends where the next layer
keyword or the closing brace begins.

    program   = { decl } EOF ;
    decl      = target | resolver | policy | probe ;
    target    = "target" IDENT "=" "host" "(" STRING ")" ;
    resolver  = "resolver" IDENT "=" "dns" "(" STRING ")" ;
    policy    = "policy" IDENT "{" [ setting { [","] setting } ] "}" ;
    setting   = IDENT literal ;
    probe     = "probe" IDENT "on" IDENT [ "via" IDENT ] [ "with" IDENT ]
                "{" { step } "}" ;
    step      = LAYER IDENT { option } { expect } ;
    LAYER     = "dns" | "tcp" | "tls" | "http" ;
    option    = IDENT literal ;
    expect    = "expect" IDENT literal ;
    literal   = INT | DURATION | STRING | IDENT ;

Each nonterminal is one method. Errors are collected. On a bad declaration
the parser skips to the next top-level keyword and keeps going, so one typo
does not hide every other error in the file.
"""

from __future__ import annotations

from pyinsa import ast
from pyinsa.errors import Diagnostic, PyinsaError
from pyinsa.lexer import T, Token, tokenize

LAYERS = ("dns", "tcp", "tls", "http")
DECL_KEYWORDS = ("target", "resolver", "policy", "probe")


class _Abort(Exception):
    """Unwinds out of a declaration after a syntax error has been recorded."""


class Parser:
    def __init__(self, tokens: list[Token]):
        self.tokens = tokens
        self.i = 0
        self.errors: list[Diagnostic] = []

    # ---- token helpers ----------------------------------------------------

    @property
    def tok(self) -> Token:
        return self.tokens[self.i]

    def at(self, kind: T, text: str | None = None) -> bool:
        t = self.tok
        return t.kind is kind and (text is None or t.text == text)

    def at_keyword(self, *words: str) -> bool:
        return self.tok.kind is T.KEYWORD and self.tok.text in words

    def next(self) -> Token:
        t = self.tok
        if t.kind is not T.EOF:
            self.i += 1
        return t

    def fail(self, expected: str) -> _Abort:
        t = self.tok
        self.errors.append(Diagnostic(t.pos, f"expected {expected}, found {t}", t.width))
        return _Abort()

    def expect(self, kind: T, text: str | None = None, what: str | None = None) -> Token:
        if self.at(kind, text):
            return self.next()
        raise self.fail(what or (f"'{text}'" if text else kind.name.lower()))

    def ident(self, what: str) -> Token:
        return self.expect(T.IDENT, what=what)

    def synchronize(self) -> None:
        self.next()
        while not self.at(T.EOF) and not self.at_keyword(*DECL_KEYWORDS):
            self.next()

    # ---- grammar ----------------------------------------------------------

    def program(self) -> ast.Program:
        decls = []
        while not self.at(T.EOF):
            try:
                decls.append(self.decl())
            except _Abort:
                self.synchronize()
        if self.errors:
            raise PyinsaError(self.errors)
        return ast.Program(tuple(decls))

    def decl(self) -> ast.Decl:
        if self.at_keyword("target"):
            return self.target()
        if self.at_keyword("resolver"):
            return self.resolver()
        if self.at_keyword("policy"):
            return self.policy()
        if self.at_keyword("probe"):
            return self.probe()
        raise self.fail("a declaration ('target', 'resolver', 'policy' or 'probe')")

    def target(self) -> ast.TargetDecl:
        start = self.next().pos
        name = self.ident("target name").text
        self.expect(T.EQUALS)
        self.expect(T.KEYWORD, "host")
        self.expect(T.LPAREN)
        host = self.string("host name")
        self.expect(T.RPAREN)
        return ast.TargetDecl(name, host, start)

    def resolver(self) -> ast.ResolverDecl:
        start = self.next().pos
        name = self.ident("resolver name").text
        self.expect(T.EQUALS)
        self.expect(T.KEYWORD, "dns")
        self.expect(T.LPAREN)
        address = self.string("resolver address")
        self.expect(T.RPAREN)
        return ast.ResolverDecl(name, address, start)

    def policy(self) -> ast.PolicyDecl:
        start = self.next().pos
        name = self.ident("policy name").text
        self.expect(T.LBRACE)
        settings = []
        while not self.at(T.RBRACE):
            key = self.ident("policy setting name")
            settings.append(ast.Setting(key.text, self.literal(), key.pos))
            if self.at(T.COMMA):
                self.next()
        self.expect(T.RBRACE)
        return ast.PolicyDecl(name, tuple(settings), start)

    def probe(self) -> ast.ProbeDecl:
        start = self.next().pos
        name = self.ident("probe name").text
        self.expect(T.KEYWORD, "on")
        target = self.ref("target name")
        resolver = policy = None
        if self.at_keyword("via"):
            self.next()
            resolver = self.ref("resolver name")
        if self.at_keyword("with"):
            self.next()
            policy = self.ref("policy name")
        self.expect(T.LBRACE)
        steps = []
        while not self.at(T.RBRACE):
            steps.append(self.step())
        self.expect(T.RBRACE)
        return ast.ProbeDecl(name, target, resolver, policy, tuple(steps), start)

    def step(self) -> ast.Step:
        if not self.at_keyword(*LAYERS):
            raise self.fail("a probe step ('dns', 'tcp', 'tls' or 'http') or '}'")
        layer = self.next()
        action = self.ident(f"an action after '{layer.text}'")
        options = []
        while self.at(T.IDENT):
            key = self.next()
            options.append(ast.Option(key.text, self.literal(), key.pos))
        expects = []
        while self.at_keyword("expect"):
            self.next()
            kind = self.ident("an assertion name after 'expect'")
            expects.append(ast.Expect(kind.text, self.literal(), kind.pos))
        return ast.Step(layer.text, action.text, tuple(options), tuple(expects), layer.pos)

    def ref(self, what: str) -> ast.Ref:
        t = self.ident(what)
        return ast.Ref(t.text, t.pos)

    def string(self, what: str) -> ast.StrLit:
        t = self.expect(T.STRING, what=f"{what} (a string)")
        return ast.StrLit(t.text, t.pos)

    def literal(self) -> ast.Literal:
        t = self.tok
        if t.kind is T.INT:
            self.next()
            return ast.IntLit(int(t.text), t.pos)
        if t.kind is T.DURATION:
            self.next()
            return ast.DurationLit(t.text, t.pos)
        if t.kind is T.STRING:
            self.next()
            return ast.StrLit(t.text, t.pos)
        if t.kind is T.IDENT:
            self.next()
            return ast.IdentLit(t.text, t.pos)
        raise self.fail("a value (number, duration, string or name)")


def parse(source: str) -> ast.Program:
    return Parser(tokenize(source)).program()
