"""Which MITRE ATT&CK data the app uses: the bundled file, an imported one or one fetched online.

Admins choose the mode in Settings:
- offline (default): the data shipped with the app (app/attack_data/enterprise.json), updated by
  importing a newer enterprise-attack.json (STIX bundle from github.com/mitre/cti) or a file in the
  app's reduced format;
- online: the server fetches the STIX bundle from MITRE once a day and switches to it when it is
  newer. "Check now" does the same on request.

Imported or fetched data is stored reduced (app/attack_data/update.py build) in the app settings
table, so every replica and every restart uses it. A replica notices a newer row on its next
request (`sync`). The newer of the stored and the bundled data is used, so an app update with
newer bundled data is not hidden by an older import.
"""

import gzip
import json
import logging
import threading
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app import attack, audit
from app.attack_data.update import URL, build, fetch
from app.models import AppSetting

log = logging.getLogger(__name__)

MODE_KEY = "attack.mode"
DATA_KEY = "attack.data"
MODES = ("offline", "online")

_loaded_stamp: datetime | None = None
_lock = threading.Lock()


class AttackDataError(ValueError):
    pass


def mode(db: Session) -> dict:
    row = db.get(AppSetting, MODE_KEY)
    value = dict(row.value) if row and isinstance(row.value, dict) else {}
    value.setdefault("mode", "offline")
    return value


def _apply(row: AppSetting | None) -> None:
    global _loaded_stamp
    stored = row.value.get("data") if row and isinstance(row.value, dict) else None
    if stored and stored.get("version", "") >= attack.bundled().get("version", ""):
        attack.use(stored)
    else:
        attack.use(None)
    _loaded_stamp = row.updated_at if row else None


def sync(db: Session) -> None:
    """Use the stored data if another replica (or a restart) changed it since it was loaded."""
    stamp = db.scalar(select(AppSetting.updated_at).where(AppSetting.key == DATA_KEY))
    if stamp == _loaded_stamp:
        return
    with _lock:
        _apply(db.get(AppSetting, DATA_KEY))


def load(db: Session) -> None:
    with _lock:
        _apply(db.get(AppSetting, DATA_KEY))


def parse(raw: bytes) -> dict:
    """An uploaded file: a STIX bundle (also gzip-compressed) or the app's reduced format."""
    if raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(raw)
        except OSError as e:
            raise AttackDataError("The file is not a valid gzip file") from e
    try:
        doc = json.loads(raw)
    except ValueError as e:
        raise AttackDataError("The file is not valid JSON") from e
    if not isinstance(doc, dict):
        raise AttackDataError("Not an ATT&CK file")
    if isinstance(doc.get("objects"), list):
        try:
            data = build(doc)
        except (KeyError, StopIteration, TypeError) as e:
            raise AttackDataError("Not an ATT&CK Enterprise STIX bundle") from e
    elif isinstance(doc.get("techniques"), dict) and isinstance(doc.get("tactics"), list):
        data = doc
    else:
        raise AttackDataError("Not an ATT&CK Enterprise STIX bundle")
    if not data.get("techniques") or not data.get("version"):
        raise AttackDataError("The file contains no ATT&CK techniques")
    if "data_components" not in data:
        raise AttackDataError(
            "The file has no data components; use an enterprise-attack.json of ATT&CK v10 or later"
        )
    return data


def store(db: Session, data: dict, username: str, origin: str) -> AppSetting:
    """Save reduced data and use it (caller commits)."""
    row = db.get(AppSetting, DATA_KEY)
    value = {
        "data": data,
        "origin": origin,
        "stored_at": datetime.now(UTC).isoformat(),
        "stored_by": username,
    }
    if row is None:
        row = AppSetting(key=DATA_KEY, value=value, updated_by=username)
        db.add(row)
    else:
        row.value, row.updated_by = value, username
    db.flush()
    with _lock:
        _apply(row)
    return row


def info(db: Session) -> dict:
    sync(db)
    d = attack.data()
    row = db.get(AppSetting, DATA_KEY)
    stored = row.value if row and isinstance(row.value, dict) else {}
    in_use_stored = bool(stored.get("data")) and d is not attack.bundled()
    m = mode(db)
    return {
        "mode": m["mode"],
        "version": d.get("version", ""),
        "source": stored.get("origin", "import") if in_use_stored else "bundled",
        "stored_at": stored.get("stored_at") if in_use_stored else None,
        "stored_by": stored.get("stored_by") if in_use_stored else None,
        "bundled_version": attack.bundled().get("version", ""),
        "techniques": len(d.get("techniques", {})),
        "data_components": len(d.get("data_components", {})),
        "last_check": m.get("last_check"),
        "last_error": m.get("last_error"),
        "url": URL,
    }


def set_mode(db: Session, new: str, username: str, user=None) -> None:
    if new not in MODES:
        raise AttackDataError(f"Unknown mode {new}")
    row = db.get(AppSetting, MODE_KEY)
    old = mode(db)
    value = {**old, "mode": new}
    if row is None:
        db.add(AppSetting(key=MODE_KEY, value=value, updated_by=username))
    else:
        row.value, row.updated_by = value, username
    if user is not None and old["mode"] != new:
        audit.record(db, user, "update", "settings", MODE_KEY, {"mode": [old["mode"], new]})


def check_online(db: Session, username: str = "system") -> bool:
    """Fetch the STIX bundle from MITRE; store it when it is newer. True = updated."""
    m = mode(db)
    row = db.get(AppSetting, MODE_KEY)
    try:
        data = build(fetch())
        error = None
    except Exception as e:  # network, proxy, format
        log.warning("ATT&CK online check failed: %s", e)
        data, error = None, str(e)[:300]
    value = {**m, "last_check": datetime.now(UTC).isoformat(), "last_error": error}
    if row is None:
        db.add(AppSetting(key=MODE_KEY, value=value, updated_by=username))
    else:
        row.value = value
    updated = False
    if data and data["version"] > attack.data().get("version", ""):
        store(db, data, username, "online")
        updated = True
    db.commit()
    return updated


class Updater:
    """Background thread: in online mode, check MITRE for new ATT&CK data once a day."""

    INTERVAL = 24 * 3600

    def __init__(self, factory: sessionmaker):
        self.factory = factory
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="attack-online", daemon=True)
        self._thread.start()

    def _due(self, db: Session) -> bool:
        m = mode(db)
        if m["mode"] != "online":
            return False
        last = m.get("last_check")
        if not last:
            return True
        try:
            age = datetime.now(UTC) - datetime.fromisoformat(last)
            return age.total_seconds() >= self.INTERVAL
        except ValueError:
            return True

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                with self.factory() as db:
                    if self._due(db):
                        check_online(db)
            except Exception:
                log.exception("ATT&CK online check failed")
            self._stop.wait(3600)

    def stop(self) -> None:
        self._stop.set()
