"""ATT&CK data components of log sources, use case suggestions, DeTT&CT import and the ATT&CK
data setting (app/datacomponents.py, app/attack_store.py)."""

import asyncio
from datetime import date
from typing import Annotated, Literal

from fastapi import APIRouter, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field, StringConstraints

from app import attack, attack_store, audit
from app import datacomponents as dcm
from app.api.deps import DB
from app.models import (
    DataComponentLevel,
    LogSourceDataComponent,
    LogSourceProfile,
    ReferenceItem,
    RefKind,
    SuggestionSnooze,
    utcnow,
)
from app.schemas import NOTE_MAX
from app.security import Admin, Editor, Reader

router = APIRouter(tags=["data components"])

Level = Literal["full", "partial"]
DcId = Annotated[str, StringConstraints(pattern=r"^DC\d{4}$")]
Origin = Literal["manual", "preset", "dettect"]


# ---------------------------------------------------------------- catalogue


class ComponentOut(BaseModel):
    id: str
    name: str
    description: str
    group: str


class ComponentGroup(BaseModel):
    name: str
    components: list[ComponentOut]


class CatalogueOut(BaseModel):
    version: str
    groups: list[ComponentGroup]


class PresetOut(BaseModel):
    key: str
    name: str
    hint: str
    platforms: list[str]
    levels: dict[str, Level]


@router.get("/attack/data-components", response_model=CatalogueOut)
def catalogue(_: Reader, db: DB) -> CatalogueOut:
    attack_store.sync(db)
    groups: dict[str, list[ComponentOut]] = {}
    for k, v in dcm.components().items():
        groups.setdefault(v["group"], []).append(ComponentOut(id=k, **v))
    return CatalogueOut(
        version=attack.data()["version"],
        groups=[
            ComponentGroup(name=g, components=sorted(c, key=lambda x: x.name))
            for g, c in sorted(groups.items())
        ],
    )


@router.get("/attack/data-components/presets", response_model=list[PresetOut])
def presets(_: Reader, db: DB) -> list[PresetOut]:
    attack_store.sync(db)
    return [
        PresetOut(
            key=k,
            name=p["name"],
            hint=p["hint"],
            platforms=p["platforms"],
            levels=dcm.preset_levels(k),
        )
        for k, p in dcm.PRESETS.items()
    ]


# ---------------------------------------------------------------- mapping of one log source


class MappingRow(BaseModel):
    component: DcId
    level: Level
    note: Annotated[str, Field(max_length=NOTE_MAX)] = ""
    origin: Origin = "manual"


class MappingOut(MappingRow):
    updated_by: str | None = None
    updated_at: str | None = None


class LogSourceMapping(BaseModel):
    log_source_id: int
    preset: str | None
    components: list[MappingOut]


class MappingIn(BaseModel):
    preset: str | None = None
    components: Annotated[list[MappingRow], Field(max_length=500)]


def _log_source(db, item_id: int) -> ReferenceItem:
    item = db.get(ReferenceItem, item_id)
    if item is None or item.kind != RefKind.log_source:
        raise HTTPException(404, "Log source not found")
    return item


def _mapping(db, item_id: int) -> LogSourceMapping:
    prof = db.get(LogSourceProfile, item_id)
    rows = dcm.mappings(db).get(item_id, {})
    return LogSourceMapping(
        log_source_id=item_id,
        preset=prof.dc_preset if prof else None,
        components=[
            MappingOut(
                component=r.component,
                level=r.level.value,
                note=r.note,
                origin=r.origin,
                updated_by=r.updated_by,
                updated_at=r.updated_at.isoformat() if r.updated_at else None,
            )
            for r in sorted(rows.values(), key=lambda r: r.component)
        ],
    )


@router.get("/log-sources/{item_id}/data-components", response_model=LogSourceMapping)
def get_mapping(item_id: int, _: Reader, db: DB) -> LogSourceMapping:
    _log_source(db, item_id)
    return _mapping(db, item_id)


def _write(db, item: ReferenceItem, rows: dict[str, MappingRow], username: str) -> dict:
    """Replace the mapping of a log source; {component name: [old, new]} of what changed."""
    current = dcm.mappings(db).get(item.id, {})
    names = dcm.components()
    changes: dict[str, list] = {}
    for dc, old in current.items():
        if dc not in rows:
            changes[names.get(dc, {}).get("name", dc)] = [old.level.value, "none"]
            db.delete(old)
    for dc, new in rows.items():
        old = current.get(dc)
        label = names.get(dc, {}).get("name", dc)
        if old is None:
            db.add(
                LogSourceDataComponent(
                    item_id=item.id,
                    component=dc,
                    level=DataComponentLevel(new.level),
                    note=new.note.strip(),
                    origin=new.origin,
                    updated_by=username,
                )
            )
            note = new.note.strip()
            changes[label] = ["none", new.level + (f" ({note})" if note else "")]
        elif old.level.value != new.level or old.note != new.note.strip():
            before = old.level.value + (f" ({old.note})" if old.note else "")
            old.level, old.note = DataComponentLevel(new.level), new.note.strip()
            old.origin, old.updated_by = new.origin, username
            changes[label] = [before, new.level + (f" ({old.note})" if old.note else "")]
    return changes


@router.put("/log-sources/{item_id}/data-components", response_model=LogSourceMapping)
def put_mapping(item_id: int, body: MappingIn, user: Editor, db: DB) -> LogSourceMapping:
    item = _log_source(db, item_id)
    attack_store.sync(db)
    known = dcm.components()
    unknown = sorted({r.component for r in body.components} - set(known))
    if unknown:
        raise HTTPException(422, f"Unknown data component: {', '.join(unknown)}")
    if body.preset is not None and body.preset not in dcm.PRESETS:
        raise HTTPException(422, f"Unknown preset: {body.preset}")
    rows = {r.component: r for r in body.components}
    changes = _write(db, item, rows, user.username)
    prof = db.get(LogSourceProfile, item_id)
    if prof is None:
        prof = LogSourceProfile(item_id=item_id, owner="")
        db.add(prof)
    if body.preset is not None and prof.dc_preset != body.preset:
        changes["preset"] = [prof.dc_preset, body.preset]
        prof.dc_preset = body.preset
    if changes:
        audit.record(db, user, "update", "log_source", item.name, {"data_components": changes})
    db.commit()
    return _mapping(db, item_id)


# ---------------------------------------------------------------- suggestions


class AttackInfo(BaseModel):
    mode: str
    version: str
    source: str
    stored_at: str | None
    stored_by: str | None
    bundled_version: str
    techniques: int
    data_components: int
    last_check: str | None
    last_error: str | None
    url: str


@router.get("/attack/suggestions")
def get_suggestions(
    _: Reader,
    db: DB,
    platform: Annotated[list[str] | None, Query()] = None,
    log_source: int | None = None,
) -> dict:
    attack_store.sync(db)
    if log_source is not None:
        _log_source(db, log_source)
    out = dcm.suggestions(db, platform or None, log_source)
    out["attack"] = attack_store.info(db)
    return out


# ---------------------------------------------------------------- snoozed suggestions (#96)

TechId = Annotated[str, StringConstraints(pattern=r"^T\d{4}(\.\d{3})?$")]


class SnoozeIn(BaseModel):
    # no date: not applicable, stays until woken
    until: date | None = None
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]


class SnoozeOut(BaseModel):
    technique: str
    until: date | None
    reason: str
    by: str
    at: str


def _current_technique(tid: str) -> str:
    if tid not in attack.data()["techniques"]:
        raise HTTPException(404, "Unknown ATT&CK technique")
    return tid


@router.put("/attack/suggestions/{technique}/snooze", response_model=SnoozeOut)
def put_snooze(technique: TechId, body: SnoozeIn, user: Editor, db: DB) -> dict:
    """Postpone a suggestion until a date, or set it aside as not applicable (no date)."""
    attack_store.sync(db)
    tid = _current_technique(technique)
    if body.until is not None and body.until <= date.today():
        raise HTTPException(422, "The date must be in the future")
    if dcm.has_rule(db, tid):
        raise HTTPException(409, "The technique already has a use case")
    row = db.get(SuggestionSnooze, tid)
    before = {"until": row.until, "reason": row.reason} if row else None
    if row is None:
        row = SuggestionSnooze(technique=tid, reason="", created_by=user.username)
        db.add(row)
    row.until = body.until
    row.reason = body.reason
    row.created_by = user.username
    row.created_at = utcnow()
    audit.record(
        db,
        user,
        "snooze",
        "suggestion",
        tid,
        {"until": body.until or "not applicable", "reason": body.reason, "before": before},
    )
    db.commit()
    return {
        "technique": tid,
        "until": row.until,
        "reason": row.reason,
        "by": row.created_by,
        "at": row.created_at.isoformat(),
    }


@router.delete("/attack/suggestions/{technique}/snooze", status_code=204)
def delete_snooze(technique: TechId, user: Editor, db: DB) -> None:
    """Wake a snoozed suggestion again."""
    row = db.get(SuggestionSnooze, technique)
    if row is None:
        raise HTTPException(404, "Not snoozed")
    audit.record(
        db, user, "unsnooze", "suggestion", technique, {"until": row.until, "reason": row.reason}
    )
    db.delete(row)
    db.commit()


# ---------------------------------------------------------------- DeTT&CT import

MAX_YAML = 5_000_000


class DettectEntry(BaseModel):
    product: Annotated[str, Field(max_length=255)]
    component: DcId
    component_name: str = ""
    quality: float = Field(ge=0, le=5)
    level: Literal["full", "partial", "none"]
    applicable_to: Annotated[str, Field(max_length=1000)] = ""
    comment: Annotated[str, Field(max_length=500)] = ""


class DettectPlanIn(BaseModel):
    entries: Annotated[list[DettectEntry], Field(max_length=5000)]
    assign: dict[str, int | None]


class DettectApplyIn(DettectPlanIn):
    file: Annotated[str, Field(max_length=255)] = ""
    # conflict key "<log source id>:<component>" -> what to keep
    choices: dict[str, Literal["mine", "theirs", "higher"]] = {}


@router.post("/log-sources/dettect/preview")
async def dettect_preview(_: Editor, db: DB, file: UploadFile = File(...)) -> dict:
    raw = await file.read(MAX_YAML + 1)
    if len(raw) > MAX_YAML:
        raise HTTPException(413, "File is larger than 5 MB")
    attack_store.sync(db)
    try:
        parsed = await asyncio.to_thread(dcm.parse_dettect, raw)
    except dcm.DettectError as e:
        raise HTTPException(422, str(e)) from None
    products = sorted({e["product"] for e in parsed["entries"]})
    auto = dcm.auto_assign(db, products)
    parsed["file"] = file.filename or ""
    parsed["products"] = [
        {
            "product": p,
            "entries": sum(e["product"] == p for e in parsed["entries"]),
            "log_source_id": auto[p],
        }
        for p in products
    ]
    return parsed


@router.post("/log-sources/dettect/plan")
def dettect_plan(body: DettectPlanIn, _: Editor, db: DB) -> dict:
    return dcm.plan(db, [e.model_dump() for e in body.entries], body.assign)


@router.post("/log-sources/dettect/apply")
def dettect_apply(body: DettectApplyIn, user: Editor, db: DB) -> dict:
    p = dcm.plan(db, [e.model_dump() for e in body.entries], body.assign)
    writes: dict[int, dict[str, MappingRow]] = {}
    for row in p["new"]:
        writes.setdefault(row["log_source_id"], {})[row["component"]] = MappingRow(
            component=row["component"],
            level=row["imported"]["level"],
            note=row["imported"]["note"],
            origin="dettect",
        )
    taken = 0
    for row in p["conflicts"]:
        choice = body.choices.get(row["key"], "mine")
        imp, mine = row["imported"], row["mine"]
        if choice == "theirs" or (
            choice == "higher" and dcm.LEVEL_POINTS[imp["level"]] > dcm.LEVEL_POINTS[mine["level"]]
        ):
            taken += 1
            writes.setdefault(row["log_source_id"], {})[row["component"]] = MappingRow(
                component=row["component"],
                level=imp["level"],
                note=imp["note"][:NOTE_MAX],
                origin="dettect",
            )
    maps = dcm.mappings(db)
    for ls_id, rows in writes.items():
        item = _log_source(db, ls_id)
        merged = {
            dc: MappingRow(component=dc, level=r.level.value, note=r.note, origin=r.origin)
            for dc, r in maps.get(ls_id, {}).items()
        }
        merged.update(rows)
        _write(db, item, merged, user.username)
    summary = {
        "file": body.file,
        "added": len(p["new"]),
        "identical_skipped": len(p["identical"]),
        "conflicts": len(p["conflicts"]),
        "conflicts_taken": taken,
        "unassigned_skipped": p["skipped"],
        "log_sources": sorted(
            {r["log_source"] for r in p["new"]} | {r["log_source"] for r in p["conflicts"]}
        ),
    }
    audit.record(db, user, "import", "dettect", body.file or "DeTT&CT file", summary)
    db.commit()
    return {**summary, "written": len(p["new"]) + taken}


# ---------------------------------------------------------------- ATT&CK data setting

MAX_ATTACK = 100_000_000


class AttackModeIn(BaseModel):
    mode: Literal["offline", "online"]


@router.get("/settings/attack", response_model=AttackInfo)
def get_attack(_: Reader, db: DB) -> dict:
    return attack_store.info(db)


@router.put("/settings/attack", response_model=AttackInfo)
def put_attack(body: AttackModeIn, user: Admin, db: DB) -> dict:
    attack_store.set_mode(db, body.mode, user.username, user)
    db.commit()
    return attack_store.info(db)


@router.post("/settings/attack/import", response_model=AttackInfo)
async def import_attack(user: Admin, db: DB, file: UploadFile = File(...)) -> dict:
    raw = await file.read(MAX_ATTACK + 1)
    if len(raw) > MAX_ATTACK:
        raise HTTPException(413, "File is larger than 100 MB")
    try:
        data = await asyncio.to_thread(attack_store.parse, raw)
    except attack_store.AttackDataError as e:
        raise HTTPException(422, str(e)) from None
    old = attack.data().get("version")
    attack_store.store(db, data, user.username, "import")
    audit.record(
        db,
        user,
        "import",
        "attack_data",
        file.filename or "ATT&CK data",
        {"version": [old, data["version"]], "techniques": len(data["techniques"])},
    )
    db.commit()
    return attack_store.info(db)


@router.post("/settings/attack/check", response_model=AttackInfo)
async def check_attack(user: Admin, db: DB) -> dict:
    await asyncio.to_thread(attack_store.check_online, db, user.username)
    return attack_store.info(db)
