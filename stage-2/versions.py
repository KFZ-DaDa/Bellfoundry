"""Validated, hashable ordering keys. Only compare keys within one ecosystem."""

import re
from functools import lru_cache


ECOSYSTEMS = ("plain", "wren", "heron", "crane")
_NUMBER = r"(?:0|[1-9][0-9]{0,8})"
_TRIPLE = rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}"
_PLAIN = re.compile(_TRIPLE)
_IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
_WREN = re.compile(rf"({_TRIPLE})(?:-({_IDENTIFIERS}))?(?:\+{_IDENTIFIERS})?")
_HERON = re.compile(
    rf"(?:({_NUMBER})!)?({_NUMBER}(?:\.{_NUMBER}){{0,4}})"
    rf"(?:(a|b|rc|\.post|\.dev)({_NUMBER}))?"
)
_SUFFIX = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
_CRANE = re.compile(rf"(?:({_NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
# Keep ASCII letters in place. Reserve character 1 for end of a non-digit
# run, with tilde below it and the punctuation just above 'z'.
_ORDER = str.maketrans({"~": 0, ".": 123, "+": 124})
_END = "\x01"


def _identifier(text):
    if not text.isdigit():
        return 0, text
    if len(text) > 9 or (len(text) > 1 and text[0] == "0"):
        raise ValueError("invalid pre-release number")
    return 1, int(text)


def _part(text):
    pairs = []
    start = 0
    while start < len(text):
        match = _RUNS.match(text, start)
        chars, digits = match.groups()
        if len(digits) > 9:
            raise ValueError("digit run too long")
        pairs.append((chars.translate(_ORDER) + _END, int(digits or "0")))
        start = match.end()
    # The next non-digit run of an exhausted part is empty. In particular,
    # 1~ sorts before 1, and a trailing empty digit run equals a zero run.
    pairs.append((_END, 0))
    return tuple(pairs)


@lru_cache(maxsize=16384)
def version_key(version, ecosystem="plain"):
    """Parse one version without changing the spelling held in public records."""
    if not isinstance(version, str) or len(version) > 64:
        raise ValueError("invalid version text")
    if ecosystem == "plain" and _PLAIN.fullmatch(version):
        return tuple(map(int, version.split(".")))
    if ecosystem == "wren" and (match := _WREN.fullmatch(version)):
        release, pre = match.groups()
        identifiers = tuple(map(_identifier, pre.split("."))) if pre else ()
        return tuple(map(int, release.split("."))), pre is None, identifiers
    if ecosystem == "heron" and (match := _HERON.fullmatch(version)):
        epoch, release, suffix, number = match.groups()
        components = tuple(map(int, release.split(".")))
        return (int(epoch or "0"), components + (0,) * (5 - len(components)),
                _SUFFIX[suffix], int(number or "0"))
    if ecosystem == "crane" and (match := _CRANE.fullmatch(version)):
        epoch, upstream, revision = match.groups()
        return int(epoch or "0"), _part(upstream), _part(revision or "0")
    raise ValueError("invalid version")
