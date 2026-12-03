"""Template helpers."""

import hashlib
from functools import lru_cache
from pathlib import Path

PUBLIC = Path(__file__).resolve().parent / "public"


@lru_cache(maxsize=None)
def asset_version(path):
    """Short fingerprint of a file under public/, for use as ?v=... in page URLs.

    The site serves /assets with a one-year "immutable" cache lifetime, so a
    changed file only reaches browsers if its URL changes too.
    """
    target = (PUBLIC / path).resolve()
    if PUBLIC.resolve() not in target.parents or not target.is_file():
        return "0"
    return hashlib.sha256(target.read_bytes()).hexdigest()[:10]
