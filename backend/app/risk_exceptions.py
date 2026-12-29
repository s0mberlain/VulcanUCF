"""Exceptions register (PROJ-11): detection gaps accepted for a limited time.

A gap is one of six kinds; `subjects` lists the gaps that exist now, `subject` finds one of them:

- test: an open finding (rule, technique and scope; the latest test decides);
- rule: the implementation is assessed and below its target;
- technique: a use case suggestion that does not apply to this environment;
- threat: a threat at or above the threshold no use case addresses (latest interview);
- log_source: never checked without issues, or the last check found issues;
- control: a compliance requirement without use case or with low coverage.

An exception (RiskException) keeps a copy of its gap and a list of versions. A version starts as
a request and is fixed once a second person approved it. The status is worked out from the dates
and from what happened since the approval (`trigger`) every time it is read; `sync` only writes
expiry and reopening to the history. An exception never changes a score.
"""

from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, date, datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session, selectinload

from app import attack, audit, drivers, priorities, purple
from app import interviews as iv
from app.models import (
    AppSetting,
    ComplianceDriver,
    GapAcceptance,
    L3UseCase,
    Lifecycle,
    LogSourceProfile,
    RiskException,
    RiskExceptionEvent,
    RiskExceptionVersion,
    RiskOwner,
    RiskOwnerDefault,
    Role,
    SuggestionSnooze,
    System,
    TestCase,
    TestEvent,
    User,
    utcnow,
)
from app.security import as_utc

APP = "Vulcan UCF"  # the author of what the app does itself
KINDS = ("test", "rule", "technique", "threat", "log_source", "control")
REFS = ("l3_id", "test_id", "item_id", "system_id", "driver_id")
ACTIVE_RULES = (Lifecycle.onboarding, Lifecycle.operational, Lifecycle.maintenance)
MONTHS = (3, 6, 12)
MONTHS_TECHNIQUE = (6, 12)
IMPORT_DAYS = 90
RENEW_DAYS = 60
ENDING_DAYS = 30
URGENT_DAYS = 7
IMPORTED = "exceptions.imported"  # AppSetting: the old acceptances were taken over

PENDING = ("request", "returned")
CURRENT = ("approved", "import")


def code(number: int) -> str:
    return f"EX-{number:03d}"


def today_() -> date:
    return date.today()


def end_after(start: date, months: int) -> date:
    """`months` after `start`; the last day of the month when it has no such day (EC-16)."""
    return iv.add_months(start, months)


# ---------------------------------------------------------------- the gaps that exist now


@dataclass
class Subject:
    kind: str
    key: str
    code: str
    title: str
    # values that make up the gap; copied into the exception when it is requested
    values: dict = field(default_factory=dict)
    since: date | None = None
    risk: int | None = None
    refs: dict[str, int] = field(default_factory=dict)
    # what a later change is compared with (trigger)
    base: dict = field(default_factory=dict)

    def copy(self) -> dict:
        d = asdict(self)
        return {
            "code": self.code,
            "title": self.title,
            "since": d["since"].isoformat() if d["since"] else None,
            "risk": self.risk,
        } | self.values


def test_key(l3_id: int | None, technique: str, scope: str, test_id: int) -> str:
    """The same finding again has the same key. A finding without rule and technique has nothing
    but its test (issue #102)."""
    own = test_id if l3_id is None and not technique else ""
    return f"{l3_id or ''}|{technique}|{own}|{scope}"


def _effective(db: Session, targets: dict[int, float], rules: Iterable[L3UseCase]) -> dict:
    risks = iv.system_risks(db)
    return {r.id: priorities.effective(r, targets, None, risks.for_rule(r)) for r in rules}


def _rules(db: Session, ids: Iterable[int] | None = None) -> list[L3UseCase]:
    q = select(L3UseCase).options(*drivers.l3_parent_options()).order_by(L3UseCase.code)
    if ids is not None:
        q = q.where(L3UseCase.id.in_(list(ids)))
    return list(db.scalars(q))


def _test_subjects(db: Session, settings, key: str | None) -> list[Subject]:
    technique = key.split("|")[1] if key else None
    found = purple.raw_gaps(db, technique)
    rules = {r.id: r for r in _rules(db, {g.l3_id for g in found if g.l3_id})}
    eff = _effective(db, settings.risk_target_map, rules.values())
    out = []
    for g in found:
        name = attack.name(g.technique) if g.technique else None
        risk = eff[g.l3_id].risk if g.l3_id in eff else None
        out.append(
            Subject(
                "test",
                test_key(g.l3_id, g.technique, g.scope, g.test_id),
                g.rule_code or g.technique,
                g.rule_name or name or g.test_title,
                {
                    "outcome": g.outcome,
                    "technique": g.technique,
                    "technique_name": name,
                    "scope": g.scope,
                    "test_id": g.test_id,
                    "test_title": g.test_title,
                    "campaign": g.campaign_name,
                    "rule": g.rule_code,
                },
                purple.day(g.executed_at),
                risk,
                {"test_id": g.test_id} | ({"l3_id": g.l3_id} if g.l3_id else {}),
                {"risk": risk},
            )
        )
    return out


def _rule_subjects(db: Session, settings, key: str | None) -> list[Subject]:
    rules = [
        r
        for r in _rules(db, [int(key)] if key else None)
        if r.lifecycle_status in ACTIVE_RULES and r.implementation is not None
    ]
    eff = _effective(db, settings.risk_target_map, rules)
    out = []
    for r in rules:
        e = eff[r.id]
        if not e.gap:
            continue
        out.append(
            Subject(
                "rule",
                str(r.id),
                r.code,
                r.name,
                {"implementation": r.implementation, "target": e.target, "rule": r.code},
                r.last_verified_at,
                e.risk,
                {"l3_id": r.id},
                {"risk": e.risk},
            )
        )
    return out


def _technique_subject(tid: str, name: str, coverage: float | None = None) -> Subject:
    return Subject("technique", tid, tid, name, {"technique": tid, "data_coverage": coverage})


def _technique_subjects(db: Session, settings, key: str | None) -> list[Subject]:
    from app import datacomponents as dcm

    if key:
        tid = attack.resolve(key)
        if tid is None or tid != key or dcm.has_rule(db, tid):
            return []
        return [_technique_subject(tid, attack.name(tid) or tid)]
    return [
        _technique_subject(t["id"], t["name"], t["coverage"])
        for t in dcm.suggestions(db, None, None)["techniques"]
        if t["state"] == "suggest"
    ]


def threat_key(system_id: int, component: str, category: str) -> str:
    return f"{system_id}|{component}|{category}"


def _systems(db: Session, ids: Iterable[int] | None = None) -> list[System]:
    q = select(System).options(iv.light_interviews()).order_by(System.name)
    if ids is not None:
        q = q.where(System.id.in_(list(ids)))
    systems = list(db.scalars(q))
    iv.load_full(db, [x for s in systems if (x := iv.latest_completed(s))])
    return systems


def _threats(system: System) -> dict[tuple[str, str], dict]:
    """(component key, category) -> the applying threat of the latest completed interview."""
    last = iv.latest_completed(system)
    if last is None:
        return {}
    return {
        (c["key"], t["category"]): t | {"component_name": c["name"]}
        for c in (last.result or {}).get("components", [])
        for t in c.get("threats", [])
        if t.get("state") == "applies"
    }


def _threat_subjects(db: Session, settings, key: str | None) -> list[Subject]:
    from app.api.systems import uncovered_threats

    found = uncovered_threats(db, settings, int(key.split("|")[0]) if key else None)
    out = []
    for system_id, risk in found:
        s = db.get(System, system_id)
        last = iv.latest_completed(s)
        k = threat_key(s.id, risk["component"], risk["category"])
        out.append(
            Subject(
                "threat",
                k,
                s.name,
                risk["title"] or risk["category"],
                {
                    "system": s.name,
                    "component": risk["component_name"],
                    "category": risk["category"],
                    "custom": risk["custom"],
                    "score": risk["score"],
                },
                last.interview_date,
                risk["level"],
                {"system_id": s.id},
                {"score": risk["score"], "interview_id": last.id},
            )
        )
    return out


def _log_source_subjects(db: Session, settings, key: str | None) -> list[Subject]:
    from app.api import log_sources

    out = []
    for x in log_sources.statuses(db, settings.default_verification_days):
        if key and x.id != int(key):
            continue
        if x.last_verified_at is not None and x.issues_at is None:
            continue
        out.append(
            Subject(
                "log_source",
                str(x.id),
                "",
                x.name,
                {
                    "check": "issues" if x.issues_at else "never",
                    "rules": len(x.rules),
                },
                x.issues_at,
                None,
                {"item_id": x.id},
            )
        )
    return out


def _control_subjects(db: Session, settings, key: str | None) -> list[Subject]:
    cov = drivers.coverage(db, settings.default_verification_days, settings.driver_low_coverage)
    return [
        Subject(
            "control",
            str(d.id),
            f"{d.source} {d.code}",
            d.name or d.code,
            {
                "source": d.source,
                "l2_count": d.l2_count,
                "coverage": d.coverage,
                "threshold": settings.driver_low_coverage,
            },
            None,
            None,
            {"driver_id": d.id},
        )
        for d in cov.compliance
        if (d.gap or d.low) and (key is None or d.id == int(key))
    ]


_FINDERS = {
    "test": _test_subjects,
    "rule": _rule_subjects,
    "technique": _technique_subjects,
    "threat": _threat_subjects,
    "log_source": _log_source_subjects,
    "control": _control_subjects,
}


def subjects(db: Session, settings, kind: str) -> list[Subject]:
    """Every gap of a kind that exists now, accepted or not."""
    return _FINDERS[kind](db, settings, None)


def subject(db: Session, settings, kind: str, key: str) -> Subject | None:
    """The gap with this key, or None when it does not exist (any more)."""
    try:
        return next((s for s in _FINDERS[kind](db, settings, key) if s.key == key), None)
    except (ValueError, IndexError):  # a key that is not one of ours
        return None


# ---------------------------------------------------------------- state of an exception


def pending(e: RiskException) -> RiskExceptionVersion | None:
    return next((v for v in reversed(e.versions) if v.state in PENDING), None)


def current(e: RiskException) -> RiskExceptionVersion | None:
    """The version that counts: the last approved one, else what was taken over."""
    done = [v for v in e.versions if v.state == "approved"]
    return done[-1] if done else next((v for v in e.versions if v.state == "import"), None)


def gone(e: RiskException) -> bool:
    """What the exception is about was deleted, or ATT&CK no longer knows the technique."""
    if e.kind == "technique":
        return attack.resolve(e.gap_key) is None
    return any(getattr(e, c) is None for c in e.refs)


def key_now(e: RiskException) -> str:
    """The key of the gap today: a revoked technique ID stands for its replacement."""
    return (attack.resolve(e.gap_key) or e.gap_key) if e.kind == "technique" else e.gap_key


def actual_end(v: RiskExceptionVersion) -> date:
    """The last day a version was, or will be, in force."""
    return min(v.ended_on, v.end_date) if v.ended_on else v.end_date


def in_force(e: RiskException, today: date | None = None) -> bool:
    v = current(e)
    return (
        v is not None
        and e.ended is None
        and e.reopened_at is None
        and v.start_date <= (today or today_()) <= v.end_date
    )


def untouched_import(e: RiskException) -> bool:
    """Taken over from an older version of the app and not completed by anyone yet."""
    v, p = current(e), pending(e)
    return v is not None and v.state == "import" and (p is None or p.origin == "import")


def request_status(e: RiskException, p: RiskExceptionVersion) -> str:
    """needs_proof | returned | waiting"""
    if p.state == "returned":
        return "returned"
    return "needs_proof" if e.kind != "technique" and p.proof is None else "waiting"


def status(e: RiskException, today: date | None = None) -> str:
    """needs_review | needs_proof | returned | waiting | in_force | expired | reopened |
    closed | revoked | withdrawn"""
    if e.ended:
        return e.ended
    if untouched_import(e):
        return "needs_review"
    v, p = current(e), pending(e)
    if v is None or v.state == "import":
        return request_status(e, p)
    if e.reopened_at is not None:
        return "reopened"
    return "in_force" if v.end_date >= (today or today_()) else "expired"


def filters(e: RiskException, today: date | None = None) -> list[str]:
    """The register filters an exception belongs to."""
    today = today or today_()
    st = status(e, today)
    out = []
    if st == "in_force":
        out.append("in_force")
        if (current(e).end_date - today).days <= ENDING_DAYS:
            out.append("ending")
    if st in ("expired", "reopened"):
        out.append("open_again")
    if st == "needs_review":
        out.append("review")
    elif not e.ended and pending(e) is not None:
        out.append("approval")
    if e.ended:
        out.append("closed")
    return out


def total_period(e: RiskException) -> tuple[date, date] | None:
    """First approved day to the (requested) end, when that is longer than 12 months."""
    if e.kind == "technique" or e.ended:
        return None
    done = [v for v in e.versions if v.state == "approved"]
    p = pending(e)
    if not done:
        return None
    start, end = done[0].start_date, (p or done[-1]).end_date
    return (start, end) if end > end_after(start, 12) else None


def renewable(e: RiskException, today: date | None = None) -> bool:
    st = status(e, today)
    if pending(e) is not None or gone(e):
        return False
    if st == "in_force":
        return (current(e).end_date - (today or today_())).days <= RENEW_DAYS
    return st in ("expired", "reopened", "needs_review")


LOAD = (selectinload(RiskException.versions).selectinload(RiskExceptionVersion.proof),)


def live(db: Session, kinds: Iterable[str] = KINDS) -> list[RiskException]:
    """Exceptions that are not closed, revoked or withdrawn."""
    return list(
        db.scalars(
            select(RiskException)
            .where(RiskException.ended.is_(None), RiskException.kind.in_(list(kinds)))
            .options(*LOAD)
            .order_by(RiskException.number)
        )
    )


def live_for(db: Session, kind: str, key: str) -> RiskException | None:
    """The live exception of a gap. One whose subject is gone never matches: databases may give
    the id of a deleted row to a new one."""
    return next((e for e in live(db, (kind,)) if not gone(e) and key_now(e) == key), None)


# ---------------------------------------------------------------- what opens a gap again


class Triggers:
    """Finds what happened since an approval that makes the accepted gap open again."""

    def __init__(self, db: Session, exceptions: list[RiskException]):
        todo = [e for e in exceptions if in_force(e) and not gone(e)]
        rules = _rules(db, {e.l3_id for e in todo if e.l3_id})
        # only the risk is read, which does not depend on the targets
        self.eff = _effective(db, priorities.DEFAULT_RISK_TARGETS, rules) if rules else {}
        systems = {e.system_id for e in todo if e.kind == "threat"}
        self.systems = {s.id: s for s in _systems(db, systems)} if systems else {}
        self.tests: dict[int, TestCase] = {}
        self.fails: list[TestEvent] = []
        since = [current(e).approved_at for e in todo if e.kind in ("test", "rule")]
        if since:
            q = (
                select(TestEvent)
                .where(
                    TestEvent.kind.in_(("result", "result_changed")),
                    TestEvent.at > min(as_utc(x) for x in since),
                )
                .order_by(TestEvent.id)
            )
            bad = {o.value for o in purple.FAILURE}
            self.fails = [x for x in db.scalars(q) if (x.data or {}).get("new") in bad]
            ids = {x.test_id for x in self.fails}
            if ids:
                self.tests = {
                    t.id: t
                    for t in db.scalars(
                        select(TestCase)
                        .where(TestCase.id.in_(ids))
                        .options(selectinload(TestCase.rules))
                    )
                }

    def _same_gap(self, e: RiskException, t: TestCase) -> bool:
        if e.kind == "rule":
            return any(r.l3_id == e.l3_id for r in t.rules)
        if not t.rules:
            return e.gap_key == test_key(None, t.technique, "", t.id)
        return any(
            e.gap_key == test_key(r.l3_id, t.technique, sc, t.id)
            for r in t.rules
            for sc in ([s for s in (r.scopes or []) if s] or [""])
        )

    def find(self, e: RiskException) -> tuple[str, datetime] | None:
        """(what happened, when), or None. For an exception in force only."""
        v = current(e)
        since = as_utc(v.approved_at)
        if e.kind in ("test", "rule"):
            for x in self.fails:
                t = self.tests.get(x.test_id)
                if as_utc(x.at) > since and t is not None and self._same_gap(e, t):
                    word = "only logged" if x.data["new"] == "logged" else "not detected"
                    return f'Test "{t.title}" recorded again: {word}', as_utc(x.at)
            eff, before = self.eff.get(e.l3_id), v.base.get("risk")
            if eff and eff.risk and before and eff.risk > before:
                return f"The risk of the rule rose from {before} to {eff.risk}", utcnow()
        if e.kind == "threat" and e.system_id in self.systems:
            s = self.systems[e.system_id]
            last = iv.latest_completed(s)
            _, component, category = e.gap_key.split("|", 2)
            now = _threats(s).get((component, category))
            before = v.base.get("score")
            score = (now or {}).get("score")
            if last and last.id != v.base.get("interview_id") and score and before:
                if score > before:
                    day = last.interview_date.isoformat()
                    return (
                        f"The interview of {day} rates the threat {score} instead of {before}",
                        as_utc(last.completed_at) if last.completed_at else utcnow(),
                    )
        return None


def active(db: Session, kinds: Iterable[str] = KINDS) -> dict[tuple[str, str], RiskException]:
    """(kind, gap key) -> the exception in force right now. Exact on every read: a gap whose
    exception expired or was opened again is not in it, whether or not `sync` ran."""
    todo = [e for e in live(db, kinds) if in_force(e) and not gone(e)]
    if not todo:
        return {}
    tr = Triggers(db, todo)
    return {(e.kind, key_now(e)): e for e in todo if tr.find(e) is None}


def log_event(
    db: Session, e: RiskException, kind: str, user: User | None, text: str = "", **changes
) -> None:
    """One entry in the exception's history and one in the audit log."""
    db.add(
        RiskExceptionEvent(
            exception_id=e.id, kind=kind, username=user.username if user else APP, text=text
        )
    )
    note = {"note": text} if text else {}
    audit.record(
        db, user, kind, "exception", f"{code(e.number)} {e.code or e.title}"[:128], note | changes,
        actor=None if user else APP,
    )  # fmt: skip


def lock(db: Session, number: int) -> RiskException | None:
    """Load an exception for a change. The update takes the write lock on both databases first,
    so of two people acting at once the second one sees what the first one did."""
    db.execute(
        update(RiskException)
        .where(RiskException.number == number)
        .values(lock=RiskException.lock + 1)
        .execution_options(synchronize_session=False)
    )
    return db.scalar(
        select(RiskException)
        .where(RiskException.number == number)
        .options(*LOAD)
        .execution_options(populate_existing=True)
    )


def sync(db: Session) -> None:
    """Write expiry and reopening to the history (and send a waiting renewal back, EC-8)."""
    todo = live(db)
    tr = Triggers(db, todo)
    due = []
    for e in todo:
        v = current(e)
        expired = v is not None and v.end_date < today_() and not v.expiry_logged
        if (expired and e.reopened_at is None) or (in_force(e) and not gone(e) and tr.find(e)):
            due.append((e.number, None if expired else tr.find(e)))
    for number, found in due:
        e = lock(db, number)
        v = current(e)
        if e.ended or e.reopened_at is not None:
            db.rollback()
            continue
        if found is None:
            if v.expiry_logged:
                db.rollback()
                continue
            v.expiry_logged = True
            log_event(db, e, "expired", None, f"Valid until {v.end_date.isoformat()}")
        elif in_force(e):
            text, at = found
            e.reopened_at, e.reopened_note = at, text
            v.ended_on = max(v.start_date, min(purple.day(at), today_()))
            log_event(db, e, "reopened", None, text)
            p = pending(e)
            if p is not None and p.state == "request" and p.origin != "import":
                p.state, p.returned_note = "returned", text
                p.returned_by, p.returned_at = APP, utcnow()
                p.revision += 1
                log_event(db, e, "returned", None, text)
        db.commit()


# ---------------------------------------------------------------- people


def can_edit(user: User | None) -> bool:
    return user is not None and user.active and user.role in (Role.admin, Role.analyst)


def editors(db: Session) -> dict[str, Role]:
    """Active admins and analysts by user name."""
    return {
        u.username: u.role
        for u in db.scalars(
            select(User).where(User.active, User.role.in_((Role.admin, Role.analyst)))
        )
    }


def owner_named(db: Session, name: str) -> RiskOwner | None:
    return db.scalar(
        select(RiskOwner).where(RiskOwner.name_key == name.strip().lower(), RiskOwner.active)
    )


def contact(o: RiskOwner) -> dict:
    return {"id": o.id, "name": o.name, "department": o.department, "email": o.email}


def inherited_owner(db: Session, s: Subject) -> dict | None:
    """The person already named on a system or log source, as a contact."""
    if s.kind == "threat":
        x = db.get(System, s.refs["system_id"])
        name, department, email = x.owner_name, x.owner_department, x.owner_email
    elif s.kind == "log_source":
        p = db.get(LogSourceProfile, s.refs["item_id"])
        name, department, email = (p.owner if p else ""), "", None
    else:
        return None
    if not name.strip():
        return None
    known = owner_named(db, name)
    if known:
        return contact(known)
    return {"id": None, "name": name.strip(), "department": department, "email": email}


def suggest_owner(db: Session, s: Subject) -> dict | None:
    """The owner a request starts with: contact + `origin` (system | log_source | l1 | source |
    other), or None (AK-42, EC-17)."""
    own = inherited_owner(db, s)
    if own:
        return own | {"origin": "system" if s.kind == "threat" else "log_source", "of": s.title}
    keys: list[tuple[str, str, str]] = []
    rule = db.get(L3UseCase, s.refs["l3_id"]) if s.refs.get("l3_id") else None
    if rule is not None:
        l1 = rule.parent.parent
        keys.append((f"l1:{l1.id}", "l1", f"{l1.code} {l1.name}"))
    if s.kind == "control":
        d = db.get(ComplianceDriver, s.refs["driver_id"])
        keys.append((f"source:{d.source_id}", "source", d.source.name))
    keys.append(("other", "other", ""))
    for key, origin, of in keys:
        row = db.get(RiskOwnerDefault, key)
        o = db.get(RiskOwner, row.owner_id) if row else None
        if o is not None and o.active:
            return contact(o) | {"origin": origin, "of": of}
    return None


# ---------------------------------------------------------------- data from before the register


def _still_accepted(db: Session) -> list[tuple[GapAcceptance, purple.Gap]]:
    """Old acceptances that count today: the finding is open and got no later result."""
    acc = {
        (a.l3_id, a.technique, a.scope, a.test_id): a
        for a in db.scalars(select(GapAcceptance).order_by(GapAcceptance.id))
    }
    if not acc:
        return []
    last = dict(
        db.execute(
            select(TestEvent.test_id, func.max(TestEvent.at))
            .where(TestEvent.kind.in_(("result", "result_changed")))
            .group_by(TestEvent.test_id)
        ).all()
    )
    out = []
    for g in purple.raw_gaps(db):
        a = acc.get((g.l3_id, g.technique, g.scope, g.test_id))
        at = last.get(g.test_id)
        if a and (at is None or as_utc(a.accepted_at) >= as_utc(at)):
            out.append((a, g))
    return out


def next_number(db: Session) -> int:
    return (db.scalar(select(func.max(RiskException.number))) or 0) + 1


def add(db: Session, s: Subject) -> RiskException:
    key = f"{s.kind}:{s.key}"
    for old in live(db, (s.kind,)):
        if old.live_key == key and gone(old):  # its row is gone and the id was given again
            old.live_key = f"{s.kind}:gone:{old.number}"
            db.flush()
    e = RiskException(
        number=next_number(db),
        kind=s.kind,
        gap_key=s.key,
        live_key=key,
        refs=sorted(s.refs),
        code=s.code[:400],
        title=s.title[:500],
        **s.refs,
    )
    db.add(e)
    db.flush()
    return e


def import_old(db: Session, settings, today: date | None = None) -> int:
    """Take over accepted findings and "not applicable" suggestions from before the register
    (AK-51 to AK-53): once, at the first start. They count as accepted for 90 more days."""
    if db.get(AppSetting, IMPORTED) is not None:
        return 0
    today = today or today_()
    until = today + timedelta(days=IMPORT_DAYS)
    n = 0

    def take(s: Subject, reason: str, by: str, at: datetime) -> RiskException:
        e = add(db, s)
        db.add(
            RiskExceptionVersion(
                exception_id=e.id,
                state="import",
                origin="import",
                reason=reason,
                end_date=until,
                gap=s.copy(),
                base=s.base,
                requested_by=by,
                requested_at=at,
                # a result after this moment opens the finding again, as before the update
                approved_at=at,
                start_date=min(purple.day(at), today),
            )
        )
        log_event(
            db, e, "imported", None, f"Accepted by {by} on {purple.day(at).isoformat()} before the "
            f"exceptions register existed; counts until {until.isoformat()}"
        )  # fmt: skip
        return e

    accepted = _still_accepted(db)
    if accepted:
        found = {s.key: s for s in _test_subjects(db, settings, None)}
        for a, g in accepted:
            s = found[test_key(g.l3_id, g.technique, g.scope, g.test_id)]
            take(s, a.reason, a.accepted_by, a.accepted_at)
            n += 1
    seen: set[str] = set()
    rows = db.scalars(select(SuggestionSnooze).where(SuggestionSnooze.until.is_(None)))
    for z in list(rows):
        tid = attack.resolve(z.technique) or z.technique
        if tid not in seen:
            seen.add(tid)
            s = _technique_subject(tid, attack.name(tid) or tid)
            e = take(s, z.reason, z.created_by, z.created_at)
            # nothing is missing for a technique but the second person (AK-52)
            db.add(
                RiskExceptionVersion(
                    exception_id=e.id,
                    state="request",
                    origin="import",
                    reason=z.reason,
                    months=12,
                    end_date=end_after(today, 12),
                    gap=s.copy(),
                    requested_by=z.created_by,
                    requested_at=datetime.now(UTC),
                )
            )
            n += 1
        db.delete(z)
    db.add(AppSetting(key=IMPORTED, value={"count": n}, updated_by=APP))
    db.commit()
    return n
