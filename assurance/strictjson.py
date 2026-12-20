"""JSON object parsing that rejects duplicate keys and nonstandard constants.

`json.loads` keeps the last value when an object repeats a key, and it
accepts NaN, Infinity, and -Infinity. Those are not strict JSON. A
repeated key is rejected at every nesting level. The three nonstandard
constants are rejected. Equality of two parsed values is typed: a
boolean is not an integer.
"""

from __future__ import annotations

import json
import math


class DuplicateJsonKey(ValueError):
    """An object key occurred more than once."""


class NonstandardJsonConstant(ValueError):
    """NaN, Infinity, or -Infinity appeared in JSON text."""


def _object_pairs(pairs):
    values = {}
    for key, value in pairs:
        if key in values:
            raise DuplicateJsonKey("duplicate JSON key")
        values[key] = value
    return values


def _reject_constant(name):
    raise NonstandardJsonConstant(name)


def loads_strict(text):
    """Parse JSON text.

    Repeated object keys raise DuplicateJsonKey. NaN, Infinity, and
    -Infinity raise NonstandardJsonConstant. Other malformed text raises
    JSONDecodeError.
    """

    return json.loads(
        text,
        object_pairs_hook=_object_pairs,
        parse_constant=_reject_constant,
    )


def contains_nonstandard_json(value):
    """True when a Python value holds NaN or an infinity."""

    if type(value) is float and (math.isnan(value) or math.isinf(value)):
        return True
    if type(value) is dict:
        return any(contains_nonstandard_json(item) for item in value.values())
    if type(value) in (list, tuple):
        return any(contains_nonstandard_json(item) for item in value)
    return False


def typed_equal(left, right):
    """Recursive equality that does not treat booleans as integers.

    Key order may differ. Sequence order may not. A type mismatch is
    unequal, including bool against int and list against tuple. NaN and
    the infinities are unequal to every value.
    """

    if type(left) is not type(right):
        return False
    if type(left) is dict:
        if set(left) != set(right):
            return False
        return all(typed_equal(left[key], right[key]) for key in left)
    if type(left) is list:
        if len(left) != len(right):
            return False
        return all(typed_equal(item, other) for item, other in zip(left, right))
    if type(left) is float:
        if math.isnan(left) or math.isnan(right) or math.isinf(left) or math.isinf(right):
            return False
        return left == right
    if type(left) in (str, int, bool, type(None)):
        return left == right
    return False
