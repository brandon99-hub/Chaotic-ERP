"""Template helpers."""

import hashlib
from pathlib import Path

PUBLIC = Path(__file__).resolve().parent / "public"

_versions = {}


def asset_version(path):
    """Short fingerprint of a file under public/, for use as ?v=... in page URLs.

    The site serves /assets with a one-year "immutable" cache lifetime, so a
    changed file only reaches browsers if its URL changes too.

    This must stay a plain function: Frappe registers template helpers from the
    `jinja` hook only if they are a `types.FunctionType`, and silently skips
    anything else (for example a functools.lru_cache wrapper), which then fails
    at render time with "'asset_version' is undefined".
    """
    if path in _versions:
        return _versions[path]
    target = (PUBLIC / path).resolve()
    if PUBLIC.resolve() not in target.parents or not target.is_file():
        return "0"
    _versions[path] = hashlib.sha256(target.read_bytes()).hexdigest()[:10]
    return _versions[path]
