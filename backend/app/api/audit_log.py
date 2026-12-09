from fastapi import APIRouter, Query
from sqlalchemy import select

from app.api.deps import DB
from app.models import AuditLog
from app.schemas import AuditOut
from app.security import AuditReader

router = APIRouter(tags=["audit"])


@router.get("/audit", response_model=list[AuditOut])
def list_audit(
    _: AuditReader,
    db: DB,
    entity: str | None = None,
    key: str | None = None,
    username: str | None = None,
    action: str | None = None,
    hide_logins: bool = False,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> list[AuditLog]:
    q = select(AuditLog).order_by(AuditLog.id.desc())
    if entity:
        q = q.where(AuditLog.entity == entity)
    if key:
        q = q.where(AuditLog.entity_key == key)
    if username:
        q = q.where(AuditLog.username == username)
    if action:
        q = q.where(AuditLog.action == action)
    if hide_logins:
        # sign-ins outnumber changes many times over; the log page hides them unless asked
        q = q.where(AuditLog.action != "login")
    return list(db.scalars(q.limit(limit).offset(offset)))


@router.get("/audit/users", response_model=list[str])
def audit_users(_: AuditReader, db: DB) -> list[str]:
    """Everyone who appears in the log, for the user filter."""
    return sorted(db.scalars(select(AuditLog.username).distinct()))
