"""Tell admins when a newer release is out.

Once a day the server asks the GitHub Releases API for the releases of UPDATE_CHECK_REPO and
keeps the newest in app_settings. Nothing about this installation is sent. Drafts and
pre-releases never count. A release whose name or notes contain "[security]" is a security
release: while one newer than the running version exists, the banner cannot be dismissed.
UPDATE_CHECK=false turns the check off, for networks without internet access.
"""

import logging
import threading
from datetime import UTC, datetime

import httpx
from sqlalchemy.orm import Session, sessionmaker

from app import buildinfo
from app.config import Settings
from app.models import AppSetting

log = logging.getLogger(__name__)

CHECK_KEY = "update_check"
DISMISS_PREFIX = "update_dismissed:"
SECURITY_MARK = "[security]"
INTERVAL = 24 * 3600


def _releases_url(repo: str) -> str:
    return f"https://api.github.com/repos/{repo.strip().strip('/')}/releases?per_page=50"


def _version(tag: str) -> str:
    return tag[1:] if tag[:1] in "vV" else tag


def fetch_latest(repo: str) -> dict:
    """The newest full release of `repo` as {version, tag, name, url, published_at, security,
    security_versions}. `security_versions` lists every recent release marked [security], so a
    security fix is not missed when a later normal release follows it."""
    r = httpx.get(
        _releases_url(repo),
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "vulcan-ucf-update-check",
        },
        timeout=10,
        follow_redirects=True,  # a renamed repository answers with a redirect
    )
    if r.status_code == 404:
        raise RuntimeError(f"Repository {repo} not found")
    r.raise_for_status()
    releases = [
        x
        for x in r.json()
        if not x.get("draft")
        and not x.get("prerelease")
        and buildinfo.parse_semver(str(x.get("tag_name") or "")) is not None
    ]
    if not releases:
        raise RuntimeError(f"No published release found for {repo}")

    def is_security(x: dict) -> bool:
        return SECURITY_MARK in f"{x.get('name') or ''}\n{x.get('body') or ''}".lower()

    top = max(releases, key=lambda x: buildinfo.parse_semver(x["tag_name"]))
    tag = str(top["tag_name"])
    return {
        "version": _version(tag),
        "tag": tag,
        "name": str(top.get("name") or tag),
        "url": str(top.get("html_url") or ""),
        "published_at": top.get("published_at"),
        "security": is_security(top),
        "security_versions": [_version(x["tag_name"]) for x in releases if is_security(x)],
    }


def stored(db: Session) -> dict:
    row = db.get(AppSetting, CHECK_KEY)
    return dict(row.value) if row else {}


def check(db: Session, settings: Settings, username: str = "system") -> dict:
    """Ask GitHub now and store the answer. A failure keeps the last known release."""
    value = stored(db)
    try:
        value["latest"] = fetch_latest(settings.update_check_repo)
        value["last_error"] = None
    except Exception as e:  # network, proxy, rate limit, unexpected answer
        log.warning("Update check failed: %s", e)
        value["last_error"] = str(e)[:300]
    value["last_check"] = datetime.now(UTC).isoformat()
    value["repo"] = settings.update_check_repo
    row = db.get(AppSetting, CHECK_KEY)
    if row is None:
        db.add(AppSetting(key=CHECK_KEY, value=value, updated_by=username))
    else:
        row.value, row.updated_by = value, username
    db.commit()
    return value


def dismissed(db: Session, user_id: int) -> str | None:
    row = db.get(AppSetting, f"{DISMISS_PREFIX}{user_id}")
    return (row.value or {}).get("version") if row else None


def dismiss(db: Session, user_id: int, username: str, version: str) -> None:
    key = f"{DISMISS_PREFIX}{user_id}"
    row = db.get(AppSetting, key)
    if row is None:
        db.add(AppSetting(key=key, value={"version": version}, updated_by=username))
    else:
        row.value, row.updated_by = {"version": version}, username
    db.commit()


def status(db: Session, settings: Settings, user_id: int) -> dict:
    """What the admin banner shows for this admin."""
    info = buildinfo.current()
    value = stored(db)
    latest = value.get("latest") if value.get("repo") == settings.update_check_repo else None
    available = bool(latest) and buildinfo.is_newer(latest["version"], info.release)
    return {
        "enabled": settings.update_check,
        "repo": settings.update_check_repo,
        "current": info.as_dict(),
        "latest": latest,
        "update_available": available,
        # any release newer than this one fixes a security problem
        "security": available
        and any(buildinfo.is_newer(v, info.release) for v in latest.get("security_versions", [])),
        "dismissed": available and dismissed(db, user_id) == latest["version"],
        "last_check": value.get("last_check"),
        "last_error": value.get("last_error") if settings.update_check else None,
    }


class Checker:
    """Background thread: check for a new release once a day (and soon after startup)."""

    def __init__(self, factory: sessionmaker, settings: Settings):
        self.factory = factory
        self.settings = settings
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="update-check", daemon=True)
        self._thread.start()

    def _due(self, db: Session) -> bool:
        value = stored(db)
        if value.get("repo") != self.settings.update_check_repo:
            return True
        try:
            age = datetime.now(UTC) - datetime.fromisoformat(value["last_check"])
        except (KeyError, TypeError, ValueError):
            return True
        return age.total_seconds() >= INTERVAL

    def _loop(self) -> None:
        # a short pause first, so startup (migrations, the ATT&CK load) is not slowed down
        if self._stop.wait(30):
            return
        while not self._stop.is_set():
            try:
                with self.factory() as db:
                    if self._due(db):
                        check(db, self.settings)
            except Exception:
                log.exception("Update check failed")
            self._stop.wait(3600)

    def stop(self) -> None:
        self._stop.set()
