from pathlib import Path

import pytest

from pyinsa import ast
from pyinsa.errors import PyinsaError
from pyinsa.parser import parse

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_basic_example_parses_into_typed_ast():
    program = parse((EXAMPLES / "basic.pyn").read_text(encoding="utf-8"))
    kinds = [type(d) for d in program.decls]
    assert kinds == [ast.TargetDecl, ast.ResolverDecl, ast.PolicyDecl, ast.ProbeDecl, ast.ProbeDecl]

    probe = program.decls[-1]
    assert probe.name == "reachability"
    assert probe.target.name == "api"
    assert [(s.layer, s.action) for s in probe.steps] == [("tcp", "connect"), ("tls", "handshake"), ("http", "get")]
    http = probe.steps[2]
    assert [e.kind for e in http.expects] == ["status", "latency"]
    assert http.expects[0].value == ast.IntLit(200, http.expects[0].value.pos)


def test_positions_are_line_and_column():
    program = parse('target api = host("example.org")\n\npolicy p { samples 2 }')
    assert (program.decls[0].pos.line, program.decls[0].pos.col) == (1, 1)
    assert (program.decls[1].pos.line, program.decls[1].pos.col) == (3, 1)


def test_probe_with_via_and_with_clauses():
    program = parse('probe p on t via r with fast { dns resolve record A }')
    probe = program.decls[0]
    assert (probe.target.name, probe.resolver.name, probe.policy.name) == ("t", "r", "fast")


def test_error_recovery_reports_every_broken_declaration():
    source = (
        'target a = host("x")\n'
        'policy p { samples }\n'          # missing value
        'target b = host("y")\n'
        'probe q on a { tcp connect port }\n'  # missing value again
    )
    with pytest.raises(PyinsaError) as info:
        parse(source)
    lines = [d.pos.line for d in info.value.diagnostics]
    assert lines == [2, 4]
    assert "expected a value" in info.value.diagnostics[0].message


def test_rendered_error_has_location_and_caret():
    source = 'target a = host(42)\n'
    with pytest.raises(PyinsaError) as info:
        parse(source)
    rendered = info.value.render("x.pyn", source)
    assert rendered.startswith("x.pyn:1:")
    assert "^" in rendered
    assert rendered.endswith("1 error found")
