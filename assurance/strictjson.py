"""JSON object parsing that rejects duplicate keys.

`json.loads` keeps the last value when an object repeats a key. That
parse is not strict. A repeated key is rejected at every nesting level.
"""

from __future__ import annotations

import json


class DuplicateJsonKey(ValueError):
    """An object key occurred more than once."""


def _object_pairs(pairs):
    values = {}
    for key, value in pairs:
        if key in values:
            raise DuplicateJsonKey("duplicate JSON key")
        values[key] = value
    return values


def loads_strict(text):
    """Parse JSON text. Repeated object keys raise DuplicateJsonKey."""

    return json.loads(text, object_pairs_hook=_object_pairs)
