"""One or more tests per checker error category."""

from pathlib import Path

import pytest

from pyinsa.checker import check
from pyinsa.errors import PyinsaError
from pyinsa.parser import parse

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
PRELUDE = 'target api = host("example.org")\nresolver cf = dns("1.1.1.1")\npolicy fast { samples 1 }\n'


def errors(source: str) -> list:
    with pytest.raises(PyinsaError) as info:
        check(parse(source))
    return info.value.diagnostics


def only_error(source: str):
    found = errors(source)
    assert len(found) == 1, [d.message for d in found]
    return found[0]


def test_examples_basic_and_demo_pass():
    for name in ("basic.pyn", "demo.pyn"):
        checked = check(parse((EXAMPLES / name).read_text(encoding="utf-8")))
        assert "api" in checked.symbols or "web" in checked.symbols


# 1. layer mismatch
def test_http_assertion_on_dns_step_is_a_layer_mismatch():
    d = only_error(PRELUDE + "probe p on api { dns resolve record A expect status 200 }")
    assert d.message.startswith("layer mismatch: 'status' is an HTTP assertion")
    assert "'dns resolve' is a DNS step" in d.message
    assert any("Assertion[HTTP]" in n and "Result[DNS]" in n for n in d.notes)


def test_dns_assertion_on_http_step_is_a_layer_mismatch():
    d = only_error(PRELUDE + "probe p on api { tcp connect port 80\n http get expect rcode NOERROR }")
    assert "'rcode' is a DNS assertion" in d.message


def test_latency_is_valid_at_every_layer():
    check(parse(PRELUDE + "probe p on api { dns resolve expect latency 1s\n"
                          " tcp connect port 80 expect latency 1s }"))


def test_bad_layer_example_reports_line_and_column():
    d = only_error((EXAMPLES / "bad_layer.pyn").read_text(encoding="utf-8"))
    assert (d.pos.line, d.pos.col) == (7, 31)


# 2. undefined references
def test_undefined_target():
    d = only_error(PRELUDE + "probe p on nowhere { tcp connect port 80 }")
    assert d.message == "undefined target 'nowhere'"


def test_undefined_policy():
    d = only_error(PRELUDE + "probe p on api with slow { tcp connect port 80 }")
    assert d.message == "undefined policy 'slow'"


# 3. reference of the wrong kind
def test_resolver_where_target_expected():
    d = only_error(PRELUDE + "probe p on cf { tcp connect port 80 }")
    assert d.message.startswith("type mismatch: 'cf' is a Resolver")
    assert d.message.endswith("expects a Target")


def test_target_where_policy_expected():
    d = only_error(PRELUDE + "probe p on api with api { tcp connect port 80 }")
    assert "'api' is a Target" in d.message and "expects a Policy" in d.message


# 4. duplicate declarations
def test_duplicate_declaration_points_at_first():
    d = only_error(PRELUDE + 'target api = host("other.org")')
    assert d.message == "duplicate declaration of 'api'"
    assert any("first declared as a Target at 1:1" in n for n in d.notes)


# 5. malformed durations and ports
def test_malformed_duration():
    d = only_error('policy p { interval 5x }')
    assert d.message == "malformed duration '5x'"


def test_port_out_of_range():
    d = only_error(PRELUDE + "probe p on api { tcp connect port 70000 }")
    assert d.message == "port 70000 is out of range"


# 6. did-you-mean suggestions
def test_did_you_mean_suggests_names_of_the_right_kind():
    d = only_error(PRELUDE + "probe p on apii { tcp connect port 80 }")
    assert "did you mean 'api'?" in d.notes


def test_did_you_mean_does_not_suggest_wrong_kind():
    # 'cf' is the only close name, but it is a Resolver, so no suggestion for a Target
    d = only_error(PRELUDE + "probe p on cff { tcp connect port 80 }")
    assert not any("did you mean" in n for n in d.notes)


def test_did_you_mean_for_misspelled_assertion():
    d = only_error(PRELUDE + "probe p on api { tcp connect port 80\n http get expect stauts 200 }")
    assert d.message == "unknown assertion 'stauts'"
    assert "did you mean 'status'?" in d.notes


# 7. tls/http without an earlier tcp connect
def test_tls_without_tcp_connect():
    d = only_error(PRELUDE + "probe p on api { tls handshake }")
    assert "'tls handshake' needs a connection" in d.message


def test_http_without_tcp_connect():
    d = only_error(PRELUDE + "probe p on api { http get path \"/\" }")
    assert "'http get' needs a connection" in d.message


def test_checker_collects_all_errors_in_one_pass():
    found = errors((EXAMPLES / "bad_many.pyn").read_text(encoding="utf-8"))
    assert len(found) == 7
