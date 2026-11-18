"""Resolve simple JSON paths like 'network.dns[3].answers[0].data'.

Used by the parser tests now and by the evidence verifier later.
"""
import re
from typing import Any

_TOKEN = re.compile(r"([^.\[\]]+)|\[(\d+)\]")


class PathError(LookupError):
    pass


def resolve(obj: Any, path: str) -> Any:
    if not path:
        raise PathError("empty path")
    for m in _TOKEN.finditer(path):
        key, idx = m.group(1), m.group(2)
        try:
            obj = obj[key] if key is not None else obj[int(idx)]
        except (KeyError, IndexError, TypeError) as e:
            raise PathError(f"cannot resolve {path!r} at {m.group(0)!r}") from e
    return obj
