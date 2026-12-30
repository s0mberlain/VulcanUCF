"""Risk owners (PROJ-11, Settings › Framework): contacts who carry a risk, and the owner a new
exception starts with per L1 use case, per compliance source and for everything else."""

from typing import Annotated

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, EmailStr, Field, StringConstraints, field_validator
from sqlalchemy import delete, func, select

from app import audit
from app.api.deps import DB
from app.models import (
    ComplianceSource,
    L1UseCase,
    RiskExceptionVersion,
    RiskOwner,
    RiskOwnerDefault,
)
from app.security import Editor, Reader

router = APIRouter(tags=["exceptions"])


class OwnerIn(BaseModel):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)]
    department: Annotated[str, StringConstraints(strip_whitespace=True, max_length=255)] = ""
    email: EmailStr | None = None
    active: bool = True

    @field_validator("email", mode="before")
    @classmethod
    def _blank_email(cls, v):
        return None if isinstance(v, str) and not v.strip() else v


class OwnerOut(BaseModel):
    id: int
    name: str
    department: str
    email: str | None
    active: bool
    # versions of exceptions that name this owner: with any, removing only deactivates
    used: int


class DefaultRow(BaseModel):
    key: str
    kind: str  # l1 | source | other
    label: str
    owner_id: int | None


class OwnersOut(BaseModel):
    owners: list[OwnerOut]
    defaults: list[DefaultRow]


class DefaultsIn(BaseModel):
    # key ("l1:3", "source:1", "other") -> owner, or null for none; keys left out stay
    defaults: dict[str, int | None] = Field(max_length=1000)


def places(db) -> list[tuple[str, str, str, dict]]:
    """(key, kind, label, id columns) of everything that can have a default."""
    out = [
        (f"l1:{x.id}", "l1", f"{x.code} {x.name}", {"l1_id": x.id})
        for x in db.scalars(select(L1UseCase).order_by(L1UseCase.sort_order, L1UseCase.code))
    ]
    out += [
        (f"source:{x.id}", "source", x.name, {"source_id": x.id})
        for x in db.scalars(select(ComplianceSource).order_by(ComplianceSource.id))
    ]
    return [*out, ("other", "other", "Everything else", {})]


def _used(db) -> dict[int, int]:
    return dict(
        db.execute(
            select(RiskExceptionVersion.owner_id, func.count())
            .where(RiskExceptionVersion.owner_id.is_not(None))
            .group_by(RiskExceptionVersion.owner_id)
        ).all()
    )


def _out(db) -> OwnersOut:
    used = _used(db)
    chosen = {d.key: d.owner_id for d in db.scalars(select(RiskOwnerDefault))}
    return OwnersOut(
        owners=[
            OwnerOut(
                id=o.id,
                name=o.name,
                department=o.department,
                email=o.email,
                active=o.active,
                used=used.get(o.id, 0),
            )
            for o in db.scalars(select(RiskOwner).order_by(RiskOwner.name_key))
        ],
        defaults=[
            DefaultRow(key=k, kind=kind, label=label, owner_id=chosen.get(k))
            for k, kind, label, _ in places(db)
        ],
    )


def _get(db, owner_id: int) -> RiskOwner:
    o = db.get(RiskOwner, owner_id)
    if o is None:
        raise HTTPException(404, "Risk owner not found")
    return o


def _unique(db, name: str, own_id: int | None = None) -> None:
    other = db.scalar(select(RiskOwner).where(RiskOwner.name_key == name.lower()))
    if other is not None and other.id != own_id:
        raise HTTPException(409, f"There is already a risk owner named {other.name}")


@router.get("/risk-owners", response_model=OwnersOut)
def list_owners(_: Reader, db: DB) -> OwnersOut:
    return _out(db)


@router.post("/risk-owners", response_model=OwnersOut, status_code=201)
def create_owner(body: OwnerIn, user: Editor, db: DB) -> OwnersOut:
    _unique(db, body.name)
    db.add(RiskOwner(**body.model_dump(), name_key=body.name.lower()))
    audit.record(db, user, "create", "risk_owner", body.name[:128], body.model_dump())
    db.commit()
    return _out(db)


@router.put("/risk-owners/{owner_id}", response_model=OwnersOut)
def update_owner(owner_id: int, body: OwnerIn, user: Editor, db: DB) -> OwnersOut:
    """Change a contact. Exceptions keep the name, department and email they were sent with."""
    o = _get(db, owner_id)
    _unique(db, body.name, o.id)
    data = body.model_dump()
    changes = audit.diff({k: getattr(o, k) for k in data}, data)
    for k, v in data.items():
        setattr(o, k, v)
    o.name_key = body.name.lower()
    if not o.active:
        db.execute(delete(RiskOwnerDefault).where(RiskOwnerDefault.owner_id == o.id))
    if changes:
        audit.record(db, user, "update", "risk_owner", o.name[:128], changes)
    db.commit()
    return _out(db)


@router.delete("/risk-owners/{owner_id}", response_model=OwnersOut)
def remove_owner(owner_id: int, user: Editor, db: DB) -> OwnersOut:
    """Remove a contact; one that an exception names is only deactivated (AK-43)."""
    o = _get(db, owner_id)
    db.execute(delete(RiskOwnerDefault).where(RiskOwnerDefault.owner_id == o.id))
    if _used(db).get(o.id):
        o.active = False
        audit.record(db, user, "update", "risk_owner", o.name[:128], {"active": [True, False]})
    else:
        audit.record(db, user, "delete", "risk_owner", o.name[:128])
        db.delete(o)
    db.commit()
    return _out(db)


@router.put("/risk-owner-defaults", response_model=OwnersOut)
def set_defaults(body: DefaultsIn, user: Editor, db: DB) -> OwnersOut:
    known = {k: (label, ids) for k, _, label, ids in places(db)}
    unknown = sorted(set(body.defaults) - set(known))
    if unknown:
        raise HTTPException(422, f"Unknown entry: {unknown[0]}")
    changes = {}
    for key, owner_id in body.defaults.items():
        label, ids = known[key]
        row = db.get(RiskOwnerDefault, key)
        old = _get(db, row.owner_id).name if row else None
        new = None
        if owner_id is None:
            if row is not None:
                db.delete(row)
        else:
            o = _get(db, owner_id)
            if not o.active:
                raise HTTPException(422, f"{o.name} is not active")
            new = o.name
            if row is None:
                db.add(RiskOwnerDefault(key=key, owner_id=o.id, **ids))
            else:
                row.owner_id = o.id
        if old != new:
            changes[label] = [old, new]
    if changes:
        audit.record(db, user, "update", "risk_owner", "defaults", changes)
    db.commit()
    return _out(db)
