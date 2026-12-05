"""Path globs with `**`, matched against a path or any of its trailing parts.

Agents report absolute paths (`/home/me/project/docs/a.md`); policies are written with
project-relative globs (`docs/**`). A glob therefore matches when it matches the whole path
or the path cut at any directory boundary.
"""

from __future__ import annotations

import re
from functools import lru_cache


@lru_cache(maxsize=512)
def compile_glob(glob: str) -> re.Pattern[str]:
    out: list[str] = []
    i = 0
    while i < len(glob):
        char = glob[i]
        if glob.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif glob.startswith("**", i):
            out.append(".*")
            i += 2
        elif char == "*":
            out.append("[^/]*")
            i += 1
        elif char == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(char))
            i += 1
    return re.compile("".join(out))


def glob_match(glob: str, path: str) -> bool:
    pattern = compile_glob(glob)
    path = path.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    if pattern.fullmatch(path):
        return True
    parts = path.strip("/").split("/")
    return any(pattern.fullmatch("/".join(parts[i:])) for i in range(len(parts)))


def any_glob(globs: tuple[str, ...] | list[str], paths: tuple[str, ...] | list[str]) -> str | None:
    """The first path that matches one of the globs."""
    for path in paths:
        for glob in globs:
            if glob_match(glob, path):
                return path
    return None
