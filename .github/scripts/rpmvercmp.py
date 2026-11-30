"""
RPM version comparison, so that the scripts don't depend on the rpm tooling being installed.

An RPM version is identified by (epoch, version, release), for example ("1", "21.0.13.1", "2.el9").
Each part is compared with the rules of RPM's rpmvercmp():

* Separators such as "." and "-" only split the string into segments and are otherwise ignored.
* A segment is either a run of digits or a run of letters.
* Digit segments are compared as numbers ("10" is newer than "9"), letter segments as text.
* A digit segment is newer than a letter segment ("1.0.1" is newer than "1.0.a").
* More segments mean newer ("1.0.1" is newer than "1.0").
* "~" sorts before everything, even before the end of the string ("1.0~rc1" is older than "1.0").
* "^" sorts after the end of the string but before any segment ("1.0" < "1.0^git1" < "1.0.1").
"""
import re

_TOKEN = re.compile(r"~|\^|\d+|[A-Za-z]+")

# Ranks used to order the different kinds of tokens.
_TILDE, _END, _CARET, _SEGMENT = 0, 1, 2, 3


def _sort_key(token):
    """Turns a token (or None for "end of string") into a tuple that sorts like RPM does."""
    if token is None:
        return (_END,)
    if token == "~":
        return (_TILDE,)
    if token == "^":
        return (_CARET,)
    if token.isdigit():
        return (_SEGMENT, 1, int(token))  # digits beat letters
    return (_SEGMENT, 0, token)


def compare_version(a, b):
    """
    Compares two version (or release) strings.
    Returns -1 if a is older than b, 0 if they are equal, 1 if a is newer than b.

    >>> compare_version("1.10", "1.9")
    1
    >>> compare_version("1.0~rc1", "1.0")
    -1
    >>> compare_version("1.0", "1.0.1")
    -1
    >>> compare_version("1.0-1", "1.0.1")  # the separator doesn't matter
    0
    >>> compare_version("1.0", "1.0")
    0
    """
    tokens_a, tokens_b = _TOKEN.findall(a), _TOKEN.findall(b)
    length = max(len(tokens_a), len(tokens_b)) + 1  # the extra item compares the ends of both strings
    padded_a = tokens_a + [None] * (length - len(tokens_a))
    padded_b = tokens_b + [None] * (length - len(tokens_b))
    for token_a, token_b in zip(padded_a, padded_b):
        key_a, key_b = _sort_key(token_a), _sort_key(token_b)
        if key_a != key_b:
            return -1 if key_a < key_b else 1
    return 0


def compare_evr(a, b):
    """
    Compares two (epoch, version, release) tuples. The epoch wins over the version, the version over the release.

    >>> compare_evr(("0", "21.0.9", "1.el9"), ("0", "21.0.13.1", "2.el9"))
    -1
    >>> compare_evr(("1", "1.0", "1"), ("0", "9.0", "1"))
    1
    """
    for part_a, part_b in zip(a, b):
        result = compare_version(part_a, part_b)
        if result:
            return result
    return 0
