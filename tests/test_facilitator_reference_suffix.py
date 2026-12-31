"""Compatibility and bounded scans for facilitator reference suffixes."""

import re
from itertools import product

import pytest

from uvd_x402_sdk.exceptions import _code_token, _strip_reference_suffix


_LEGACY_SUFFIX = re.compile(r"\s*\(ref: [^)]*\)\s*$")


def test_reference_suffix_matches_legacy_on_generated_text():
    fragments = (
        "", "ERR", "(ref: ", "(REF: ", "(ref:", "(", ")", "(ref: one)",
        " éΣ", "\t", "\n", "\r\n", "\u00a0", "\u2003", "/", "\\",
    )
    for parts in product(fragments, repeat=4):
        message = "".join(parts)
        assert _strip_reference_suffix(message) == _LEGACY_SUFFIX.sub("", message), repr(message)
        expected = _LEGACY_SUFFIX.sub("", message.strip()).strip().lower()
        assert _code_token(message) == expected, repr(message)


@pytest.mark.parametrize(("message", "expected"), [
    ("ERROR (ref: outer (ref: inner)", "error"),
    ("ERROR (ref: first) (ref: second)", "error (ref: first)"),
    ("ERROR (ref: id) detail)", "error (ref: id) detail)"),
    ("ERROR (ref: open", "error (ref: open"),
    ("ERROR)", "error)"),
    ("ERROR\u2003(ref: id)\u00a0", "error"),
])
def test_reference_suffix_boundaries(message, expected):
    assert _code_token(message) == expected


class _MeasuredText(str):
    """Count the size of each delimiter search window."""

    searched = 0

    def find(self, substring, start=0, end=None):
        end = len(self) if end is None else end
        self.searched += end - start
        return super().find(substring, start, end)

    def rfind(self, substring, start=0, end=None):
        end = len(self) if end is None else end
        self.searched += end - start
        return super().rfind(substring, start, end)


@pytest.mark.parametrize("ending", ["detail)", "(ref: final)"])
def test_long_reference_suffix_search_has_a_linear_scan_budget(ending):
    prefix = "ERROR " + "(ref: part " * 4096 + ")"
    message = _MeasuredText(prefix + " " + ending + "\u2003")
    expected = prefix if ending == "(ref: final)" else message

    assert _strip_reference_suffix(message) == expected
    assert 0 < message.searched <= 2 * len(message)
