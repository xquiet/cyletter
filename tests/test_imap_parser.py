# SPDX-License-Identifier: GPL-3.0-or-later
import pytest

from cyletter.core.imap import ProtocolError
from cyletter.core.imap import utf7
from cyletter.core.imap.parser import (fetch_dict, parse_response, parse_uid_set,
                                     quote)


def test_fetch_with_literal_and_section():
    r = parse_response(
        '* 3 FETCH (UID 7 FLAGS (\\Seen \\Flagged) '
        'BODY[HEADER.FIELDS (FROM TO)] \x000\x00 X NIL)', [b"hello"])
    assert (r.kind, r.number) == ("FETCH", 3)
    d = fetch_dict(r.data[0])
    assert d["FLAGS"] == ["\\Seen", "\\Flagged"]
    assert d["BODY[HEADER.FIELDS (FROM TO)]"] == b"hello"
    assert d["X"] is None


def test_status_with_code():
    r = parse_response("A1 OK [APPENDUID 38505 3955] done", [])
    assert (r.tag, r.kind, r.code, r.text) == (
        "A1", "OK", ("APPENDUID", ["38505", "3955"]), "done")


def test_list_quoted_escapes():
    r = parse_response('* LIST (\\HasNoChildren) "/" "A \\"b\\""', [])
    assert r.data == [["\\HasNoChildren"], "/", 'A "b"']


def test_untagged_without_text_and_continuation():
    assert parse_response("* 5 EXISTS", []).number == 5
    assert parse_response("+ ready", []).kind == "CONTINUE"


@pytest.mark.parametrize("bad", ["* LIST (a", '* LIST "abc', "* OK [CODE"])
def test_malformed_raises(bad):
    with pytest.raises(ProtocolError):
        parse_response(bad, [])


def test_nesting_bomb():
    with pytest.raises(ProtocolError):
        parse_response("* X " + "(" * 500, [])


def test_uid_set_limits():
    assert parse_uid_set("1:3,7") == [1, 2, 3, 7]
    with pytest.raises(ProtocolError):
        parse_uid_set("1:99999999")


def test_quote():
    assert quote('a"b\\c') == '"a\\"b\\\\c"'
    assert quote("caffè") == "caffè".encode()


def test_utf7_roundtrip():
    for name in ("INBOX", "Posta inviata", "Entrata & Uscita", "Caffè/日本語"):
        assert utf7.decode(utf7.encode(name)) == name
    assert utf7.encode("&") == "&-"
    assert utf7.decode("&AOk-") == "é"
