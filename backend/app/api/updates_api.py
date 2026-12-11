"""The running version (everyone signed in) and the "new version available" banner (admins)."""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app import buildinfo, updates
from app.api.deps import DB, SettingsDep
from app.security import Admin, Reader

router = APIRouter(prefix="/system", tags=["system"])


class DismissIn(BaseModel):
    version: str


@router.get("/version")
def running_version(_: Reader, settings: SettingsDep) -> dict:
    info = buildinfo.current().as_dict()
    repo = settings.update_check_repo.strip().strip("/")
    info["repo_url"] = f"https://github.com/{repo}" if repo else None
    return info


@router.get("/update")
def update_status(user: Admin, db: DB, settings: SettingsDep) -> dict:
    return updates.status(db, settings, user.id)


@router.post("/update/check")
def check_now(user: Admin, db: DB, settings: SettingsDep) -> dict:
    if not settings.update_check:
        raise HTTPException(409, "The update check is turned off (UPDATE_CHECK=false)")
    updates.check(db, settings, user.username)
    return updates.status(db, settings, user.id)


@router.post("/update/dismiss")
def dismiss(body: DismissIn, user: Admin, db: DB, settings: SettingsDep) -> dict:
    s = updates.status(db, settings, user.id)
    if not s["update_available"] or s["latest"]["version"] != body.version:
        raise HTTPException(409, "This is not the version the banner shows. Reload and retry.")
    if s["security"]:
        raise HTTPException(409, "A security update cannot be dismissed")
    updates.dismiss(db, user.id, user.username, body.version)
    return updates.status(db, settings, user.id)
