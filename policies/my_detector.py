"""Example plugin detector: internal host names.

A plugin is any function `detect(text, context)` that returns spans: (start, end),
(start, end, note) or {"start": …, "end": …, "note": …}. `context` tells it where the text
sits: {"scope", "path", "files", "tool", "kind"}.
"""

import re

_INTERNAL = re.compile(r"\b[a-z0-9-]+\.(?:corp|internal|intra)\.example\.com\b")


def detect(text: str, context: dict) -> list[tuple[int, int, str]]:
    if context["scope"] == "tools":  # tool definitions are the agent's own, not our data
        return []
    return [(match.start(), match.end(), "internal host name") for match in _INTERNAL.finditer(text)]
