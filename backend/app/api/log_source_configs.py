"""Configuration files of log sources with git-like history (issue #118).

A log source can hold up to MAX_FILES configuration files: a Cribl pipeline, a Sentinel data
collection rule, an agent or system config ... Each file has a name (unique within the log
source, case ignored, archived files included), a platform, a format and a description. Its
content is versioned exactly like a rule configuration (app/configs.py): every save is an
immutable commit, a restore is a new commit, a save based on an outdated commit is refused,
and commits can carry tags. JSON, YAML and XML are checked before a commit; plain text is not.

Files are never deleted: an archived file is hidden, read only and removed from the connected
git repository, and keeps its history. Renames and other changes to a file's details are kept
as events and shown in its history between the commits.
"""

import re
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit, configs
from app.api.configs import CommitIn, CommitOut, CommitWithContent, ConfigOut, RestoreIn, TagIn
from app.api.configs import commit_out as _commit_out
from app.api.deps import DB
from app.models import (
    ConfigCommit,
    ConfigTag,
    LogSourceConfigEvent,
    LogSourceConfigFile,
    ReferenceItem,
    RefKind,
)
from app.security import Admin, Editor, Reader

router = APIRouter(tags=["log source configuration files"])

MAX_FILES = 50
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,119}$")
Platform = Literal["cribl", "sentinel", "splunk", "agent", "system", "other"]
Format = Literal["json", "yaml", "xml", "text"]
MEDIA = {"json": "application/json", "yaml": "application/yaml", "xml": "application/xml"}

FileName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
Description = Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)]
Message = Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)]


class FileIn(BaseModel):
    name: FileName
    platform: Platform = "other"
    format: Format = "text"
    description: Description = ""
    content: str = Field("", description="Optional first version (r1); empty = no commit yet")
    message: Message = ""


class FilePatch(BaseModel):
    name: FileName | None = None
    platform: Platform | None = None
    format: Format | None = None
    description: Description | None = None


class FileOut(BaseModel):
    id: int
    item_id: int
    name: str
    platform: str
    format: str
    description: str
    archived: bool
    created_by: str
    created_at: datetime
    git_path: str | None
    head: CommitOut | None
    commits: int


class EventOut(BaseModel):
    id: int
    kind: str
    changes: dict
    username: str
    at: datetime


def _item(db: Session, item_id: int) -> ReferenceItem:
    item = db.get(ReferenceItem, item_id)
    if item is None or item.kind != RefKind.log_source:
        raise HTTPException(404, "Log source not found")
    return item


def _file(db: Session, item_id: int, file_id: int) -> LogSourceConfigFile:
    _item(db, item_id)
    f = db.get(LogSourceConfigFile, file_id)
    if f is None or f.item_id != item_id:
        raise HTTPException(404, "Configuration file not found")
    return f


def _writable(f: LogSourceConfigFile) -> None:
    if f.archived:
        raise HTTPException(409, f"{f.name} is archived: restore it first")


def _key(f: LogSourceConfigFile) -> str:
    return f"{f.item.name}/{f.name}"


def file_out(db: Session, f: LogSourceConfigFile, head: ConfigCommit | None = None) -> FileOut:
    h = head if head is not None else configs.head(db, f)
    return FileOut(
        id=f.id,
        item_id=f.item_id,
        name=f.name,
        platform=f.platform,
        format=f.format,
        description=f.description,
        archived=f.archived,
        created_by=f.created_by,
        created_at=f.created_at,
        git_path=f.git_path,
        head=_commit_out(h) if h else None,
        commits=h.rev if h else 0,
    )


def _check_name(db: Session, item_id: int, name: str, own_id: int | None = None) -> None:
    if not NAME_RE.fullmatch(name) or ".." in name:
        raise HTTPException(
            422,
            "File names use letters, digits, spaces, '.', '_' and '-' and start with a letter "
            "or digit (up to 120 characters)",
        )
    for other in db.scalars(
        select(LogSourceConfigFile).where(LogSourceConfigFile.item_id == item_id)
    ):
        if other.id != own_id and other.name.lower() == name.lower():
            state = " (archived)" if other.archived else ""
            raise HTTPException(
                409, f"This log source already has a file called {other.name}{state}"
            )


def _check_content(fmt: str, content: str) -> None:
    res = configs.check_content(fmt, content)
    if not res.valid:
        where = f" (line {res.line}, column {res.column})" if res.line else ""
        raise HTTPException(422, f"Invalid {configs.FORMAT_LABEL[fmt]}{where}: {res.error}")


def _active_count(db: Session, item_id: int) -> int:
    return len(
        list(
            db.scalars(
                select(LogSourceConfigFile.id).where(
                    LogSourceConfigFile.item_id == item_id,
                    LogSourceConfigFile.archived.is_(False),
                )
            )
        )
    )


def _event(db: Session, f: LogSourceConfigFile, kind: str, user: str, changes: dict) -> None:
    db.add(LogSourceConfigEvent(file_id=f.id, kind=kind, username=user, changes=changes))


def active_files(db: Session, item_id: int) -> list[LogSourceConfigFile]:
    return list(
        db.scalars(
            select(LogSourceConfigFile)
            .where(LogSourceConfigFile.item_id == item_id, LogSourceConfigFile.archived.is_(False))
            .order_by(LogSourceConfigFile.name)
        )
    )


BASE = "/log-sources/{item_id}/config-files"
ONE = BASE + "/{file_id}"


@router.get(BASE, response_model=list[FileOut])
def list_files(
    item_id: int, _: Reader, db: DB, archived: bool = Query(False, description="Include archived")
) -> list[FileOut]:
    _item(db, item_id)
    q = select(LogSourceConfigFile).where(LogSourceConfigFile.item_id == item_id)
    if not archived:
        q = q.where(LogSourceConfigFile.archived.is_(False))
    files = list(db.scalars(q.order_by(LogSourceConfigFile.archived, LogSourceConfigFile.name)))
    heads = configs.heads_for(db, "ls_file", [f.id for f in files])
    return [file_out(db, f, heads.get(f.id)) for f in files]


@router.post(BASE, response_model=FileOut, status_code=201)
def create_file(item_id: int, body: FileIn, user: Editor, db: DB) -> FileOut:
    item = _item(db, item_id)
    _check_name(db, item_id, body.name)
    if _active_count(db, item_id) >= MAX_FILES:
        raise HTTPException(422, f"A log source can hold at most {MAX_FILES} configuration files")
    if body.content.strip():
        _check_content(body.format, body.content)
    f = LogSourceConfigFile(
        item_id=item_id,
        name=body.name,
        platform=body.platform,
        format=body.format,
        description=body.description,
        archived=False,
        created_by=user.username,
    )
    db.add(f)
    db.flush()
    _event(db, f, "created", user.username, {"name": f.name})
    if body.content.strip():
        configs.make_commit(db, f, body.content, body.message or "Create file", user.username)
    audit.record(
        db,
        user,
        "create",
        "log_source_config",
        f"{item.name}/{f.name}",
        {"platform": f.platform, "format": f.format},
    )
    db.commit()
    return file_out(db, f)


@router.patch(ONE, response_model=FileOut)
def update_file(item_id: int, file_id: int, body: FilePatch, user: Editor, db: DB) -> FileOut:
    f = _file(db, item_id, file_id)
    _writable(f)
    before = {
        "name": f.name,
        "platform": f.platform,
        "format": f.format,
        "description": f.description,
    }
    after = {k: v for k, v in body.model_dump(exclude_none=True).items()}
    if "name" in after and after["name"] != f.name:
        _check_name(db, item_id, after["name"], own_id=f.id)
    changes = audit.diff(before, {**before, **after})
    if not changes:
        return file_out(db, f)
    key_before = _key(f)
    for k, v in after.items():
        setattr(f, k, v)
    if "name" in changes:
        _event(db, f, "renamed", user.username, {"name": changes["name"]})
    rest = {k: v for k, v in changes.items() if k != "name"}
    if rest:
        _event(db, f, "details", user.username, rest)
    audit.record(db, user, "update", "log_source_config", key_before, changes)
    db.info["git_dirty"] = True  # a rename moves the file in the repository
    db.commit()
    return file_out(db, f)


@router.post(ONE + "/archive", response_model=FileOut)
def archive_file(item_id: int, file_id: int, user: Editor, db: DB) -> FileOut:
    f = _file(db, item_id, file_id)
    if f.archived:
        return file_out(db, f)
    f.archived = True
    _event(db, f, "archived", user.username, {})
    audit.record(db, user, "archive", "log_source_config", _key(f))
    db.info["git_dirty"] = True
    db.commit()
    return file_out(db, f)


@router.post(ONE + "/unarchive", response_model=FileOut)
def unarchive_file(item_id: int, file_id: int, user: Editor, db: DB) -> FileOut:
    f = _file(db, item_id, file_id)
    if not f.archived:
        return file_out(db, f)
    _check_name(db, item_id, f.name, own_id=f.id)
    if _active_count(db, item_id) >= MAX_FILES:
        raise HTTPException(422, f"A log source can hold at most {MAX_FILES} configuration files")
    f.archived = False
    _event(db, f, "restored", user.username, {})
    audit.record(db, user, "unarchive", "log_source_config", _key(f))
    db.info["git_dirty"] = True
    db.commit()
    return file_out(db, f)


@router.get(ONE + "/events", response_model=list[EventOut])
def file_events(item_id: int, file_id: int, _: Reader, db: DB) -> list[LogSourceConfigEvent]:
    _file(db, item_id, file_id)
    q = (
        select(LogSourceConfigEvent)
        .where(LogSourceConfigEvent.file_id == file_id)
        .order_by(LogSourceConfigEvent.at.desc(), LogSourceConfigEvent.id.desc())
    )
    return list(db.scalars(q))


# ---------------------------------------------------------------- content and history


def _commit_or_404(db: Session, f: LogSourceConfigFile, ref: str) -> ConfigCommit:
    c = configs.find(db, f, ref)
    if c is None:
        raise HTTPException(404, f"No commit or tag '{ref}'")
    return c


@router.get(ONE + "/config", response_model=ConfigOut)
def get_content(item_id: int, file_id: int, _: Reader, db: DB) -> ConfigOut:
    f = _file(db, item_id, file_id)
    h = configs.head(db, f)
    return ConfigOut(
        head=_commit_out(h) if h else None,
        content=h.content if h else "",
        commits=h.rev if h else 0,
    )


@router.put(ONE + "/config", response_model=CommitOut, status_code=201)
def save_content(item_id: int, file_id: int, body: CommitIn, user: Editor, db: DB):
    f = _file(db, item_id, file_id)
    _writable(f)
    current = configs.head(db, f)
    current_sha = current.sha if current else None
    if body.base_sha != current_sha:
        # like a rejected git push: someone committed in between
        return JSONResponse(
            status_code=409,
            content={
                "detail": f"r{current.rev} by {current.author} was saved after you started "
                "editing. Review the changes and merge by hand."
                if current
                else "The file was changed",
                "head": _commit_out(current).model_dump(mode="json") if current else None,
                "diff": configs.diff_lines(current.content if current else "", body.content),
            },
        )
    _check_content(f.format, body.content)
    if (current.content if current else "") == body.content:
        raise HTTPException(422, "Nothing to commit: the content is unchanged")
    c = configs.make_commit(db, f, body.content, body.message, user.username)
    audit.record(
        db,
        user,
        "config_commit",
        "log_source_config",
        _key(f),
        {"rev": c.rev, "sha": c.sha[:7], "message": c.message},
    )
    db.commit()
    return _commit_out(c)


@router.get(ONE + "/history", response_model=list[CommitOut])
def file_history(item_id: int, file_id: int, _: Reader, db: DB) -> list[CommitOut]:
    return [_commit_out(c) for c in configs.history(db, _file(db, item_id, file_id))]


@router.get(ONE + "/commits/{ref}", response_model=CommitWithContent)
def file_commit(item_id: int, file_id: int, ref: str, _: Reader, db: DB) -> CommitWithContent:
    c = _commit_or_404(db, _file(db, item_id, file_id), ref)
    return CommitWithContent(**_commit_out(c).model_dump(), content=c.content)


@router.get(ONE + "/diff")
def file_diff(
    item_id: int,
    file_id: int,
    _: Reader,
    db: DB,
    to: str,
    from_: str | None = Query(None, alias="from"),
) -> dict:
    """Diff between two commits. Without `from`, against the parent of `to`."""
    f = _file(db, item_id, file_id)
    new = _commit_or_404(db, f, to)
    if from_:
        old = _commit_or_404(db, f, from_)
    else:
        old = configs.find(db, f, new.parent_sha) if new.parent_sha else None
    return {
        "from": _commit_out(old).model_dump(mode="json") if old else None,
        "to": _commit_out(new).model_dump(mode="json"),
        **configs.diff_lines(old.content if old else "", new.content),
    }


@router.post(ONE + "/restore/{ref}", response_model=CommitOut, status_code=201)
def file_restore(
    item_id: int, file_id: int, ref: str, body: RestoreIn, user: Editor, db: DB
) -> CommitOut:
    f = _file(db, item_id, file_id)
    _writable(f)
    src = _commit_or_404(db, f, ref)
    current = configs.head(db, f)
    if current and current.content == src.content:
        raise HTTPException(422, f"r{src.rev} has the same content as the latest version")
    msg = body.message.strip() or f"Restore r{src.rev} ({src.sha[:7]})"
    c = configs.make_commit(db, f, src.content, msg[:500], user.username, restored_from=src.sha)
    audit.record(
        db,
        user,
        "config_restore",
        "log_source_config",
        _key(f),
        {"rev": c.rev, "from_rev": src.rev},
    )
    db.commit()
    return _commit_out(c)


@router.post(ONE + "/tags", response_model=CommitOut, status_code=201)
def file_tag(item_id: int, file_id: int, body: TagIn, user: Editor, db: DB) -> CommitOut:
    f = _file(db, item_id, file_id)
    if not configs.TAG_RE.fullmatch(body.name):
        raise HTTPException(
            422, "Tag names use letters, digits, '.', '_' and '-' (up to 100 characters)"
        )
    if body.name in configs.tag_names(db, f):
        raise HTTPException(409, f"Tag '{body.name}' already exists")
    target = _commit_or_404(db, f, body.ref) if body.ref else configs.head(db, f)
    if target is None:
        raise HTTPException(422, "There is no version to tag yet")
    configs.add_tag(db, f, target, body.name, user.username)
    audit.record(
        db, user, "config_tag", "log_source_config", _key(f), {"tag": body.name, "rev": target.rev}
    )
    db.commit()
    return _commit_out(target)


@router.delete(ONE + "/tags/{name}", status_code=204)
def file_untag(item_id: int, file_id: int, name: str, user: Admin, db: DB) -> None:
    f = _file(db, item_id, file_id)
    tag = db.scalar(
        select(ConfigTag).join(ConfigCommit).where(configs.owner_filter(f), ConfigTag.name == name)
    )
    if tag is None:
        raise HTTPException(404, "Tag not found")
    audit.record(db, user, "config_untag", "log_source_config", _key(f), {"tag": name})
    db.delete(tag)
    db.info["git_dirty"] = True
    db.commit()


@router.get(ONE + "/download")
def file_download(
    item_id: int, file_id: int, _: Reader, db: DB, ref: str | None = None
) -> Response:
    f = _file(db, item_id, file_id)
    c = _commit_or_404(db, f, ref) if ref else configs.head(db, f)
    if c is None:
        raise HTTPException(404, "There is no version yet")
    name = f.name
    if c.rev != configs.head(db, f).rev:
        stem, dot, ext = name.rpartition(".")
        name = f"{stem}-r{c.rev}.{ext}" if dot and stem else f"{name}-r{c.rev}"
    safe = re.sub(r'["\\\r\n]', "_", name)
    return Response(
        c.content,
        media_type=MEDIA.get(f.format, "text/plain"),
        headers={"Content-Disposition": f'attachment; filename="{safe}"'},
    )
