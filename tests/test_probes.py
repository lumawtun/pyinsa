"""Tests for probe parsing on bad input. A broken reply should fail the step, never crash."""

import struct

import pytest

from pyinsa.probes import StepFailed, _parse_dns


def _header(qd=0, an=0, rcode=0):
    return struct.pack("!HHHHHH", 0x1234, 0x8180 | rcode, qd, an, 0, 0)


def test_good_reply_parses():
    question = b"\x07example\x03org\x00" + struct.pack("!HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([93, 184, 215, 14])
    out = _parse_dns(_header(qd=1, an=1) + question + answer)
    assert out["answers"] == ["93.184.215.14"]


@pytest.mark.parametrize("msg", [
    b"",                                               # empty
    b"\x12\x34\x81",                                   # shorter than a header
    _header(qd=1) + b"\x07exam",                       # question name cut off
    _header(an=1) + b"\xc0\x0c" + b"\x00\x01",         # answer record cut off
    _header(an=1) + b"\x00" + struct.pack("!HHIH", 1, 1, 60, 4) + b"\x01\x02",  # rdata too short
])
def test_malformed_reply_is_a_failed_step(msg):
    with pytest.raises(StepFailed, match="malformed DNS reply"):
        _parse_dns(msg)
