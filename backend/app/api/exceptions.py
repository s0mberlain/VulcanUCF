"""Exceptions register (PROJ-11): request, proof, approval by a second person, renewal, end.

Who may do what is decided here, not in the pages: only the requester adds the proof or changes
a request, only another admin approves it or sends it back, nobody deletes an exception. Every
change loads the exception with `rx.lock`, so two people acting at once are handled one after
the other. See app/risk_exceptions.py for the kinds of gap and the status.
"""

import csv
import io
from datetime import date
from typing import Annotated, Literal

from fastapi import APIRouter, File, HTTPException, Query, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app import attack_store, audit, exception_report, files
from app import risk_exceptions as rx
from app.api.deps import DB, SettingsDep
from app.api.output import csv_safe
from app.models import (
    L3UseCase,
    RiskException,
    RiskExceptionProof,
    RiskExceptionVersion,
    RiskOwner,
    Role,
    System,
    User,
    utcnow,
)
from app.schemas import TEXT_MAX
from app.security import Admin, Editor, Reader

router = APIRouter(tags=["exceptions"])

Kind = Literal["test", "rule", "technique", "threat", "log_source", "control"]
Text = Annotated[str, StringConstraints(strip_whitespace=True, max_length=TEXT_MAX)]
Note = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
PROOF_TYPES = "Only PDF, PNG or JPEG files can be a proof; save an email as PDF first"
CHANGED = "The request was changed in the meantime. This is its current state."


class ContentIn(BaseModel):
    """What a request says. Everything but reason and months is left out for a technique."""

    reason: Text = ""
    controls: Text = ""
    fix_plan: Text = ""
    fix_by: date | None = None
    residual_risk: Annotated[int, Field(ge=1, le=5)] | None = None
    # an entry of Settings › Risk owners, or the person named on the system or log source
    owner_id: int | None = None
    owner_inherited: bool = False
    months: int | None = None


class CreateIn(ContentIn):
    kind: Kind
    key: Annotated[str, StringConstraints(min_length=1, max_length=400)]


class ApproveIn(BaseModel):
    revision: int
    # "the proof comes from the risk owner and fits the request", or for a technique "it does
    # not occur in our environment"
    confirmed: bool = False


class ReturnIn(BaseModel):
    revision: int
    note: Note


class NoteIn(BaseModel):
    note: Note


# ------------------------------------------------------------------ serialisation


def _proof_out(p: RiskExceptionProof | None) -> dict | None:
    if p is None:
        return None
    return {
        k: getattr(p, k)
        for k in ("filename", "content_type", "size", "sha256", "uploaded_by", "uploaded_at")
    }


def _version_out(v: RiskExceptionVersion) -> dict:
    keys = (
        "id number state origin revision reason controls fix_plan fix_by residual_risk owner_id "
        "owner_name owner_department owner_email months end_date gap requested_by requested_at "
        "returned_note returned_by returned_at approved_by approved_at start_date ended_on"
    ).split()
    return {k: getattr(v, k) for k in keys} | {
        "actual_end": rx.actual_end(v) if v.start_date else None,
        "proof": _proof_out(v.proof),
    }


class _Lookup:
    """Names the rows link to, read once."""

    def __init__(self, db, exceptions: list[RiskException]):
        rules = {e.l3_id for e in exceptions if e.l3_id}
        systems = {e.system_id for e in exceptions if e.system_id}
        self.rules = (
            dict(
                db.execute(
                    select(L3UseCase.id, L3UseCase.code).where(L3UseCase.id.in_(rules))
                ).all()
            )
            if rules
            else {}
        )
        self.archived = (
            set(db.scalars(select(System.id).where(System.id.in_(systems), System.archived)))
            if systems
            else set()
        )


def _row(e: RiskException, look: _Lookup) -> dict:
    today = rx.today_()
    cur, p = rx.current(e), rx.pending(e)
    shown = cur if cur is not None and cur.state == "approved" else p or cur or e.versions[-1]
    st = rx.status(e, today)
    total = rx.total_period(e)
    return {
        "number": e.number,
        "code": rx.code(e.number),
        "kind": e.kind,
        "key": rx.key_now(e),
        "subject_code": e.code,
        "subject_title": e.title,
        "gap": shown.gap,
        "status": st,
        "request_status": rx.request_status(e, p) if p is not None and not e.ended else None,
        "filters": rx.filters(e, today),
        "residual_risk": shown.residual_risk,
        "owner": shown.owner_name,
        "requested_by": (p or shown).requested_by,
        "approved_by": cur.approved_by if cur else None,
        "end_date": (cur or shown).end_date,
        # the gap counts as accepted today
        "accepted": rx.in_force(e, today),
        "days_left": (cur.end_date - today).days if cur else None,
        "reopened_at": e.reopened_at,
        "reopened_note": e.reopened_note,
        "gone": rx.gone(e),
        "archived": e.system_id in look.archived,
        "total_from": total[0] if total else None,
        "total_to": total[1] if total else None,
        # where the gap is shown in the app
        "rule": look.rules.get(e.l3_id),
        "test_id": e.test_id,
        "system_id": e.system_id,
        "log_source_id": e.item_id,
        "driver_id": e.driver_id,
    }


def _get(db, number: int) -> RiskException:
    e = db.scalar(select(RiskException).where(RiskException.number == number).options(*rx.LOAD))
    if e is None:
        raise HTTPException(404, "Exception not found")
    return e


def _locked(db, number: int) -> RiskException:
    e = rx.lock(db, number)
    if e is None:
        raise HTTPException(404, "Exception not found")
    return e


def _single_admin(db) -> bool:
    return sum(1 for r in rx.editors(db).values() if r == Role.admin) == 1


def _blocked(db, settings, e: RiskException, p: RiskExceptionVersion) -> str | None:
    """Why nobody can approve the request now, or None:
    gone | fixed | end_passed | returned | needs_proof"""
    if rx.gone(e):
        return "gone"
    if rx.subject(db, settings, e.kind, rx.key_now(e)) is None:
        return "fixed"
    if p.end_date < rx.today_():
        return "end_passed"
    st = rx.request_status(e, p)
    return None if st == "waiting" else st


def _may_change(user: User, p: RiskExceptionVersion, editors: dict) -> bool:
    """The requester changes a request. Nobody has asked for an imported one yet, so whoever
    completes it becomes the requester (AK-53)."""
    return user.username in editors and (p.requested_by == user.username or p.origin == "import")


def _detail(db, settings, user: User, e: RiskException) -> dict:
    editors = rx.editors(db)
    cur, p, st = rx.current(e), rx.pending(e), rx.status(e)
    editor = rx.can_edit(user)
    is_admin = editor and user.role == Role.admin
    found = None if e.ended or rx.gone(e) else rx.subject(db, settings, e.kind, rx.key_now(e))
    blocked = _blocked(db, settings, e, p) if p is not None and not e.ended else None
    open_request = p is not None and not e.ended
    own = open_request and p.requested_by == user.username
    return _row(e, _Lookup(db, [e])) | {
        "request": _version_out(p) if open_request else None,
        "versions": [
            _version_out(v)
            for v in reversed(e.versions)
            if v.state in ("approved", "import")
            or (e.ended == "withdrawn" and v.state == "dropped")
        ],
        "events": [
            {"kind": x.kind, "username": x.username, "at": x.at, "text": x.text}
            for x in reversed(e.events)
        ],
        "ended_at": e.ended_at,
        "ended_by": e.ended_by,
        "ended_note": e.ended_note,
        # the gap as it is today; null when it no longer exists
        "now": found.copy() if found else None,
        "blocked": blocked,
        "single_admin": bool(
            open_request and _single_admin(db) and editors.get(p.requested_by) == Role.admin
        ),
        "can": {
            "change": bool(open_request and _may_change(user, p, editors)),
            "proof": bool(own and editor and e.kind != "technique"),
            "withdraw": bool(own and editor),
            "take_over": bool(
                open_request and editor and not own and p.requested_by not in editors
            ),
            "review": bool(is_admin and open_request and p.state == "request" and not own),
            "request": bool(editor and rx.renewable(e)),
            "close": bool(editor and cur is not None and not e.ended),
            "revoke": bool(is_admin and st == "in_force"),
        },
    }


# ------------------------------------------------------------------ reading


@router.get("/exceptions")
def register(_: Reader, db: DB) -> list[dict]:
    """Every exception, newest first, with the filters it belongs to."""
    rx.sync(db)
    all_ = list(
        db.scalars(select(RiskException).options(*rx.LOAD).order_by(RiskException.number.desc()))
    )
    look = _Lookup(db, all_)
    return [_row(e, look) for e in all_]


@router.get("/exceptions/live")
def live(_: Reader, db: DB) -> list[dict]:
    """The exceptions that are not closed, revoked or withdrawn: for the labels on the pages
    that show the gaps."""
    rx.sync(db)
    all_ = [e for e in rx.live(db) if not rx.gone(e)]
    look = _Lookup(db, all_)
    keys = "number code kind key status accepted end_date rule log_source_id driver_id".split()
    return [{k: r[k] for k in keys} for r in (_row(e, look) for e in all_)]


@router.get("/exceptions/work")
def work(user: Reader, db: DB) -> dict:
    """What is to do: for the requester and for the admins who can approve (AK-38), and the
    numbers Home shows (AK-39). Archived systems make no reminders (EC-13)."""
    rx.sync(db)
    editors = rx.editors(db)
    all_ = rx.live(db)
    look = _Lookup(db, all_)
    items, counts = [], {"ending": 0, "open_again": 0}
    for e in all_:
        if e.system_id in look.archived:
            continue
        row = _row(e, look)
        for f in counts:
            counts[f] += f in row["filters"]
        p, st = rx.pending(e), row["status"]
        days = row["days_left"]
        if st == "needs_review":
            task = "review"
        elif p is not None:
            task = {"needs_proof": "proof", "returned": "returned", "waiting": "approve"}[
                row["request_status"]
            ]
        elif st in ("expired", "reopened"):
            task = st
        elif st == "in_force" and days <= rx.ENDING_DAYS:
            task = "ending"
        else:
            continue
        requester = row["requested_by"]
        is_admin = editors.get(user.username) == Role.admin
        # nobody is left to remind when the requester lost the account: then every editor is
        mine = user.username in (editors if requester not in editors else {requester})
        if task == "approve":
            mine = is_admin and requester != user.username
        elif task == "review" and p is not None:  # a technique only needs a second person
            mine = is_admin and requester != user.username
        items.append(
            {
                "number": e.number,
                "code": row["code"],
                "kind": e.kind,
                "title": e.title,
                "subject_code": e.code,
                "task": task,
                "due": (rx.current(e) or p).end_date,
                "urgent": task == "ending" and days <= rx.URGENT_DAYS,
                "requested_by": requester,
                "mine": mine,
            }
        )
    return {"items": items} | counts


@router.get("/exceptions/gaps")
def gaps(_: Editor, db: DB, settings: SettingsDep, kind: Kind) -> list[dict]:
    """The gaps of a kind that exist now, to pick one for a new exception (AK-8)."""
    attack_store.sync(db)
    taken = {rx.key_now(e): e for e in rx.live(db, (kind,)) if not rx.gone(e)}
    return [
        {
            "key": s.key,
            "code": s.code,
            "title": s.title,
            "gap": s.copy(),
            "exception": taken[s.key].number if s.key in taken else None,
        }
        for s in rx.subjects(db, settings, kind)
    ]


@router.get("/exceptions/gap")
def gap(
    _: Editor, db: DB, settings: SettingsDep, kind: Kind, key: Annotated[str, Query(max_length=400)]
) -> dict:
    """One gap for the form: its copy, the suggested risk owner and an exception it has."""
    attack_store.sync(db)
    s = rx.subject(db, settings, kind, key)
    if s is None:
        raise HTTPException(404, "This gap does not exist (any more)")
    e = rx.live_for(db, kind, key)
    return {
        "kind": kind,
        "key": s.key,
        "code": s.code,
        "title": s.title,
        "gap": s.copy(),
        "owner": rx.suggest_owner(db, s) if kind != "technique" else None,
        "inherited": rx.inherited_owner(db, s),
        "exception": e.number if e else None,
    }


# ------------------------------------------------------------------ export

COLUMNS = (
    "exception version kind gap gap_details reason compensating_controls fix_plan fix_by "
    "residual_risk risk_owner owner_department owner_email proof_file proof_sha256 requested_by "
    "requested_at approved_by approved_at valid_from valid_to status_today"
).split()

From = Annotated[date, Query(alias="from")]
To = Annotated[date, Query(alias="to")]


def _export_rows(db, start: date, end: date, closed: bool) -> list[dict]:
    if end < start:
        raise HTTPException(422, "The end of the period is before its start")
    rx.sync(db)
    return exception_report.rows(db, start, end, closed)


@router.get("/exceptions/report.csv")
def report_csv(_: Reader, db: DB, start: From, end: To, closed: bool = True) -> Response:
    """The register for a period, one line per version that was in force in it (AK-47)."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(COLUMNS)
    for r in _export_rows(db, start, end, closed):
        w.writerow([csv_safe("" if r[c] is None else str(r[c])) for c in COLUMNS])
    name = f"exceptions-{start.isoformat()}-{end.isoformat()}.csv"
    return Response(
        "\ufeff" + buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


@router.get("/exceptions/report.pdf")
def report_pdf(_: Reader, db: DB, start: From, end: To, closed: bool = True) -> Response:
    data = exception_report.pdf(_export_rows(db, start, end, closed), start, end, closed)
    name = f"exceptions-{start.isoformat()}-{end.isoformat()}.pdf"
    return Response(
        data,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


@router.get("/exceptions/{number}")
def detail(number: int, user: Reader, db: DB, settings: SettingsDep) -> dict:
    rx.sync(db)
    return _detail(db, settings, user, _get(db, number))


# ------------------------------------------------------------------ request


def _fill(db, v: RiskExceptionVersion, body: ContentIn, s: rx.Subject) -> bool:
    """Check a request and put it on the version; True when the risk owner is another one."""
    technique = s.kind == "technique"
    missing = []
    if not body.reason:
        missing.append("reason")
    if body.months is None:
        missing.append("duration")
    owner = None
    if not technique:
        missing += [
            label
            for label, value in (
                ("compensating controls", body.controls),
                ("fix plan", body.fix_plan),
                ("fix date", body.fix_by),
                ("residual risk", body.residual_risk),
            )
            if not value
        ]
        if body.owner_inherited:
            owner = rx.inherited_owner(db, s)
        elif body.owner_id is not None:
            o = db.get(RiskOwner, body.owner_id)
            if o is None or (not o.active and o.id != v.owner_id):
                raise HTTPException(422, "This risk owner is not active")
            owner = rx.contact(o)
        if owner is None:
            missing.append("risk owner")
    if missing:
        raise HTTPException(422, "Please fill in: " + ", ".join(missing))
    allowed = rx.MONTHS_TECHNIQUE if technique else rx.MONTHS
    if body.months not in allowed:
        choice = " or ".join(str(m) for m in allowed)
        raise HTTPException(422, f"The duration must be {choice} months")
    today = rx.today_()
    if body.fix_by is not None and body.fix_by < today and not technique:
        raise HTTPException(422, "The fix date cannot be in the past")
    before = (v.owner_name, v.owner_department, v.owner_email)
    v.reason, v.months = body.reason, body.months
    v.end_date = rx.end_after(today, body.months)
    v.gap, v.requested_at = s.copy(), utcnow()
    if not technique:
        v.controls, v.fix_plan = body.controls, body.fix_plan
        v.fix_by, v.residual_risk = body.fix_by, body.residual_risk
        v.owner_id, v.owner_name = owner["id"], owner["name"]
        v.owner_department, v.owner_email = owner["department"], owner["email"]
    return before != (v.owner_name, v.owner_department, v.owner_email)


def _taken(e: RiskException) -> HTTPException:
    return HTTPException(409, f"{rx.code(e.number)} already covers this gap")


@router.post("/exceptions", status_code=201)
def create(body: CreateIn, user: Editor, db: DB, settings: SettingsDep) -> dict:
    attack_store.sync(db)
    s = rx.subject(db, settings, body.kind, body.key)
    if s is None:
        raise HTTPException(409, "This gap does not exist (any more)")
    for attempt in range(3):
        e = rx.live_for(db, body.kind, body.key)
        if e is not None:
            raise _taken(e)
        v = RiskExceptionVersion(state="request", origin="first", requested_by=user.username)
        _fill(db, v, body, s)
        try:
            e = rx.add(db, s)
            v.exception_id = e.id
            db.add(v)
            rx.log_event(db, e, "requested", user, v.reason, until=v.end_date)
            db.commit()
            break
        except IntegrityError:
            # someone else took the gap or the number at the same moment (EC-1)
            db.rollback()
            if attempt == 2:
                raise
    db.expire_all()
    return _detail(db, settings, user, _get(db, e.number))


def _open_request(e: RiskException) -> RiskExceptionVersion:
    p = rx.pending(e)
    if e.ended or p is None:
        raise HTTPException(409, "There is no open request on this exception")
    return p


def _own_request(db, user: User, e: RiskException) -> RiskExceptionVersion:
    p = _open_request(e)
    if p.requested_by != user.username:
        raise HTTPException(403, f"Only the requester ({p.requested_by}) can do this")
    return p


def _done(db, settings, user: User, e: RiskException) -> dict:
    number = e.number
    db.commit()
    db.expire_all()
    return _detail(db, settings, user, _get(db, number))


def _subject_now(db, settings, e: RiskException) -> rx.Subject:
    if rx.gone(e):
        raise HTTPException(409, "What this exception is about was deleted; it cannot be renewed")
    s = rx.subject(db, settings, e.kind, rx.key_now(e))
    if s is None:
        raise HTTPException(409, "The gap is fixed: withdraw the request or close the exception")
    return s


def _point_to(e: RiskException, s: rx.Subject) -> None:
    """Follow the gap: the finding of a later test, the replacement of a revoked technique."""
    for column, value in s.refs.items():
        setattr(e, column, value)
    e.gap_key, e.live_key = s.key, f"{s.kind}:{s.key}"
    e.refs, e.code, e.title = sorted(s.refs), s.code[:400], s.title[:500]


@router.post("/exceptions/{number}/request")
def renew(number: int, body: ContentIn, user: Editor, db: DB, settings: SettingsDep) -> dict:
    """Ask for a renewal, or complete an entry taken over from before the register."""
    rx.sync(db)
    e = _locked(db, number)
    if rx.pending(e) is not None:
        raise HTTPException(409, "There is already an open request")
    if rx.gone(e):
        raise HTTPException(409, "What this exception is about was deleted; it cannot be renewed")
    if not rx.renewable(e):
        raise HTTPException(
            409, f"It can be renewed in the last {rx.RENEW_DAYS} days, or after it ended"
        )
    s = _subject_now(db, settings, e)
    first = rx.current(e).state == "import"
    v = RiskExceptionVersion(
        exception_id=e.id,
        state="request",
        origin="first" if first else "renewal",
        requested_by=user.username,
    )
    _fill(db, v, body, s)
    _point_to(e, s)
    db.add(v)
    kind = "requested" if first else "renewal_requested"
    rx.log_event(db, e, kind, user, v.reason, until=v.end_date)
    return _done(db, settings, user, e)


@router.put("/exceptions/{number}/request")
def change(number: int, body: ContentIn, user: Editor, db: DB, settings: SettingsDep) -> dict:
    """Change an open request and send it (again)."""
    e = _locked(db, number)
    p = _open_request(e)
    if p.requested_by != user.username and p.origin != "import":
        raise HTTPException(403, f"Only the requester ({p.requested_by}) can do this")
    s = _subject_now(db, settings, e)
    other_owner = _fill(db, p, body, s)
    _point_to(e, s)
    if p.origin == "import":
        p.origin, p.requested_by = "first", user.username
    p.state = "request"
    p.revision += 1
    rx.log_event(db, e, "changed", user, p.reason, until=p.end_date)
    if other_owner and p.proof is not None:  # the proof shows the consent of someone else (EC-6)
        rx.log_event(db, e, "proof_removed", user, f"{p.proof.filename}: another risk owner")
        p.proof = None
    return _done(db, settings, user, e)


@router.post("/exceptions/{number}/withdraw")
def withdraw(number: int, user: Editor, db: DB, settings: SettingsDep) -> dict:
    """Take a request back: a first one ends the exception, a renewal only goes away."""
    e = _locked(db, number)
    p = _own_request(db, user, e)
    p.state = "dropped"
    p.revision += 1
    if rx.current(e) is None:
        _end(e, "withdrawn", user, "")
        rx.log_event(db, e, "withdrawn", user)
    else:
        rx.log_event(db, e, "renewal_withdrawn", user)
    return _done(db, settings, user, e)


@router.post("/exceptions/{number}/take-over")
def take_over(number: int, user: Editor, db: DB, settings: SettingsDep) -> dict:
    """Become the requester when the requester can no longer act (EC-4); the proof stays."""
    e = _locked(db, number)
    p = _open_request(e)
    if p.requested_by in rx.editors(db):
        raise HTTPException(409, f"{p.requested_by} can still act on this request")
    old, p.requested_by = p.requested_by, user.username
    p.revision += 1
    rx.log_event(db, e, "taken_over", user, f"from {old}")
    return _done(db, settings, user, e)


# ------------------------------------------------------------------ proof


@router.post("/exceptions/{number}/proof", status_code=201)
async def add_proof(
    number: int, user: Editor, db: DB, settings: SettingsDep, file: UploadFile = File(...)
) -> dict:
    """Attach the file that shows the risk owner's consent; a new one replaces the old one."""
    e = _get(db, number)
    if e.kind == "technique":
        raise HTTPException(409, "A technique that is not applicable needs no proof")
    _own_request(db, user, e)
    name, kind, data, sha = await files.read_upload(
        file, db, settings, types_message=PROOF_TYPES, viewable_message=PROOF_TYPES
    )
    e = _locked(db, number)
    p = _own_request(db, user, e)
    if p.proof is not None:
        rx.log_event(db, e, "proof_removed", user, p.proof.filename)
        p.proof = None
        db.flush()
    p.proof = RiskExceptionProof(
        filename=name,
        content_type=files.TYPES[kind][0],
        size=len(data),
        sha256=sha,
        data=data,
        uploaded_by=user.username,
    )
    p.revision += 1
    rx.log_event(db, e, "proof_added", user, name, sha256=sha)
    return _done(db, settings, user, e)


@router.delete("/exceptions/{number}/proof")
def remove_proof(number: int, user: Editor, db: DB, settings: SettingsDep) -> dict:
    e = _locked(db, number)
    p = _own_request(db, user, e)
    if p.proof is None:
        raise HTTPException(404, "There is no proof")
    rx.log_event(db, e, "proof_removed", user, p.proof.filename)
    p.proof = None
    p.revision += 1
    return _done(db, settings, user, e)


@router.get("/exceptions/{number}/versions/{version_id}/proof")
def proof_content(
    number: int, version_id: int, user: Reader, db: DB, download: bool = False
) -> Response:
    e = _get(db, number)
    v = next((v for v in e.versions if v.id == version_id), None)
    if v is None or v.proof is None:
        raise HTTPException(404, "File not found")
    p = v.proof
    audit.record_access(
        db,
        user,
        "download" if download else "view",
        "exception_proof",
        rx.code(number),
        {"file": p.filename},
    )
    return files.file_response(p.data, p.filename, p.content_type, not download)


# ------------------------------------------------------------------ approval


def _reviewed(db, user: User, e: RiskException, revision: int) -> RiskExceptionVersion:
    p = _open_request(e)
    if p.requested_by == user.username:
        raise HTTPException(403, "You asked for this yourself; another admin must decide")
    if p.revision != revision:
        raise HTTPException(409, CHANGED)
    if p.state != "request":
        raise HTTPException(409, "The request was sent back and is with the requester")
    return p


BLOCKED = {
    "gone": "What this exception is about was deleted",
    "fixed": "The gap is fixed: the requester should withdraw the request",
    "end_passed": "The requested end date is over: the request must be sent again",
    "returned": "The request was sent back and is with the requester",
    "needs_proof": "The proof of the risk owner is missing",
}


@router.post("/exceptions/{number}/approve")
def approve(number: int, body: ApproveIn, user: Admin, db: DB, settings: SettingsDep) -> dict:
    rx.sync(db)
    e = _locked(db, number)
    p = _reviewed(db, user, e, body.revision)
    reason = _blocked(db, settings, e, p)
    if reason:
        raise HTTPException(409, BLOCKED[reason])
    if not body.confirmed:
        raise HTTPException(422, "Confirm that you checked the request")
    s = _subject_now(db, settings, e)
    today = rx.today_()
    old = rx.current(e)
    if old is not None and old.ended_on is None and old.end_date >= today:
        old.ended_on = today
    p.state, p.number = "approved", sum(v.state == "approved" for v in e.versions) + 1
    p.approved_by, p.approved_at, p.start_date = user.username, utcnow(), today
    p.base = s.base
    p.revision += 1
    e.reopened_at, e.reopened_note = None, ""
    rx.log_event(
        db, e, "approved", user, f"Version {p.number}, valid until {p.end_date.isoformat()}",
        requested_by=p.requested_by,
    )  # fmt: skip
    return _done(db, settings, user, e)


@router.post("/exceptions/{number}/return")
def send_back(number: int, body: ReturnIn, user: Admin, db: DB, settings: SettingsDep) -> dict:
    e = _locked(db, number)
    p = _reviewed(db, user, e, body.revision)
    p.state, p.returned_note = "returned", body.note
    p.returned_by, p.returned_at = user.username, utcnow()
    p.revision += 1
    rx.log_event(db, e, "returned", user, body.note)
    return _done(db, settings, user, e)


# ------------------------------------------------------------------ end


def _end(e: RiskException, how: str, user: User, note: str) -> None:
    e.ended, e.ended_at, e.ended_by, e.ended_note = how, utcnow(), user.username, note
    e.live_key = None
    today = rx.today_()
    cur, p = rx.current(e), rx.pending(e)
    if cur is not None and cur.ended_on is None and cur.end_date >= today:
        cur.ended_on = today
    if p is not None:
        p.state = "dropped"
        p.revision += 1


@router.post("/exceptions/{number}/close")
def close(number: int, body: NoteIn, user: Editor, db: DB, settings: SettingsDep) -> dict:
    """The gap is fixed (or an imported entry is no longer wanted)."""
    rx.sync(db)
    e = _locked(db, number)
    if e.ended or rx.current(e) is None:
        raise HTTPException(409, "Only an approved exception can be closed")
    _end(e, "closed", user, body.note)
    rx.log_event(db, e, "closed", user, body.note)
    return _done(db, settings, user, e)


@router.post("/exceptions/{number}/revoke")
def revoke(number: int, body: NoteIn, user: Admin, db: DB, settings: SettingsDep) -> dict:
    """Take an approval back: the gap is open again at once."""
    rx.sync(db)
    e = _locked(db, number)
    if rx.status(e) != "in_force":
        raise HTTPException(409, "Only an exception in force can be revoked")
    _end(e, "revoked", user, body.note)
    rx.log_event(db, e, "revoked", user, body.note)
    return _done(db, settings, user, e)
