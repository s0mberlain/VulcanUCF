"""Free labels on tests, campaigns and library templates (issue #114).

A tag is a short text. "APT29" and "apt29" are the same tag: a new tag takes the spelling of a
tag already in use, so the list of tags stays clean. Filters match all picked tags (AND),
ignoring case.
"""

import re
from collections.abc import Iterable

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Campaign, TestCase, TestTemplate

MAX_LEN = 40
MAX_TAGS = 20
_SPACE = re.compile(r"\s+")


def key(tag: str) -> str:
    return tag.casefold()


def known(db: Session, campaign_ids: Iterable[int] | None = None) -> list[str]:
    """Every tag in use, in its first spelling, sorted. With campaign_ids (a red team account),
    only the tags of those campaigns and their tests."""
    if campaign_ids is None:
        lists = [
            *db.scalars(select(TestCase.tags)),
            *db.scalars(select(Campaign.tags)),
            *db.scalars(select(TestTemplate.tags)),
        ]
    else:
        ids = list(campaign_ids)
        lists = [
            *db.scalars(select(TestCase.tags).where(TestCase.campaign_id.in_(ids))),
            *db.scalars(select(Campaign.tags).where(Campaign.id.in_(ids))),
        ]
    seen: dict[str, str] = {}
    for tags in lists:
        for tag in tags or []:
            seen.setdefault(key(tag), tag)
    return sorted(seen.values(), key=key)


def clean(db: Session, raw: list[str]) -> list[str]:
    """Trim, drop empty and repeated tags, check the limits and reuse the spelling in use."""
    spelling = {key(x): x for x in known(db)}
    out: dict[str, str] = {}
    for tag in raw:
        tag = _SPACE.sub(" ", tag).strip()
        if not tag:
            continue
        if len(tag) > MAX_LEN:
            raise HTTPException(422, f"A tag can have at most {MAX_LEN} characters: {tag[:50]}")
        out.setdefault(key(tag), spelling.get(key(tag), tag))
    if len(out) > MAX_TAGS:
        raise HTTPException(422, f"At most {MAX_TAGS} tags per item")
    return list(out.values())


def matches(tags: list[str] | None, wanted: list[str] | None) -> bool:
    """True when every wanted tag is among the tags (AND, ignoring case)."""
    if not wanted:
        return True
    have = {key(x) for x in tags or []}
    return all(key(w.strip()) in have for w in wanted if w.strip())


def diff(old: list[str], new: list[str]) -> dict[str, list[str]]:
    o, n = {key(x) for x in old}, {key(x) for x in new}
    return {
        "added": [x for x in new if key(x) not in o],
        "removed": [x for x in old if key(x) not in n],
    }
