"""PROJ-11: exceptions register (gaps accepted for a limited time).

Test names carry the acceptance criterion (ak) or edge case (ec) of
features/PROJ-11-ausnahmen-register/spec.md.
"""

import csv
import io
import threading
from datetime import UTC, date, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from app import attack
from app import risk_exceptions as rx
from app.models import (
    AppSetting,
    AuditLog,
    GapAcceptance,
    L3UseCase,
    RiskException,
    RiskExceptionVersion,
    SuggestionSnooze,
    TestCase,
)
from tests.conftest import login
from tests.test_interviews import complete, component, new_system, save, start, threat
from tests.test_proj3_tests import RULE, RULE2, iso, quick, scopes  # noqa: F401

PDF = b"%PDF-1.4\n%proof\n"
TECH = "T1558.003"


@pytest.fixture
def analyst(make_user):
    return make_user("analyst")


@pytest.fixture
def auditor(make_user):
    return make_user("auditor")


@pytest.fixture
def boss(make_user):
    """A second admin."""
    return make_user("admin", "boss")


@pytest.fixture
def owner(admin):
    r = admin.post("/api/risk-owners", json={"name": "Head of IT", "department": "IT"})
    assert r.status_code == 201, r.text
    return r.json()["owners"][0]


@pytest.fixture
def at(monkeypatch):
    """Move the day the register works with."""

    def move(**delta):
        day = date.today() + timedelta(**delta)
        monkeypatch.setattr(rx, "today_", lambda: day)
        return day

    return move


@pytest.fixture
def weak_rule(admin):
    """RULE below its target: implementation 30 %, risk 3 -> target 60 %."""
    r = admin.patch(
        f"/api/l3/{RULE}",
        json={
            "effectiveness": 0.8,
            "implementation": 0.3,
            "coverage": 0.8,
            "risk_level": 3,
            "lifecycle_status": "operational",
        },
    )
    assert r.status_code == 200, r.text
    return gap_of(admin, "rule", RULE)


def gap_of(client, kind, code):
    rows = client.get("/api/exceptions/gaps", params={"kind": kind}).json()
    return next(x for x in rows if code in (x["code"], x["title"]))


def body(owner, **extra):
    return {
        "reason": "Agent rollout is late",
        "controls": "Manual review of the logs",
        "fix_plan": "Roll out the agent",
        "fix_by": (date.today() + timedelta(days=60)).isoformat(),
        "residual_risk": 3,
        "owner_id": owner["id"],
        "months": 6,
    } | extra


def ok(r, code=200):
    assert r.status_code == code, r.text
    return r.json()


def request(client, gap, kind, owner=None, **extra):
    data = body(owner, **extra) if owner else {"reason": "No Active Directory", "months": 12}
    return ok(client.post("/api/exceptions", json={"kind": kind, "key": gap["key"]} | data), 201)


def prove(client, n, name="mail.pdf", data=PDF, code=201):
    return ok(client.post(f"/api/exceptions/{n}/proof", files={"file": (name, data)}), code)


def approve(client, x, code=200, **extra):
    r = client.post(
        f"/api/exceptions/{x['number']}/approve",
        json={"revision": x["request"]["revision"], "confirmed": True} | extra,
    )
    return ok(r, code)


def accepted(client, boss, gap, kind, owner=None, **extra):
    x = request(client, gap, kind, owner, **extra)
    if owner:
        x = prove(client, x["number"])
    return approve(boss, x)


def get(client, n):
    return ok(client.get(f"/api/exceptions/{n}"))


def accept_finding(client, boss, g, reason="legacy"):
    """Accept a row of /api/test-gaps with an approved exception."""
    o = ok(client.get("/api/risk-owners"))["owners"]
    o = o or ok(client.post("/api/risk-owners", json={"name": "CISO"}), 201)["owners"]
    return accepted(client, boss, {"key": g["exception_key"]}, "test", o[0], reason=reason)


def registered(client, flt=None):
    rows = ok(client.get("/api/exceptions"))
    return [r["number"] for r in rows if flt is None or flt in r["filters"]]


# ------------------------------------------------------------------ register and rights


def test_ak2_red_team_has_no_access(app, admin, analyst, weak_rule, owner):
    until = (date.today() + timedelta(days=9)).isoformat()
    red = {"username": "red", "role": "red_team", "password": "red-password-1234"}
    ok(admin.post("/api/users", json=red | {"expires_at": f"{until}T00:00:00Z"}), 201)
    red = login(TestClient(app), "red", "red-password-1234")
    n = request(analyst, weak_rule, "rule", owner)["number"]
    for path in ("", f"/{n}", "/live", "/work", "/gaps?kind=rule", "/report.csv"):
        assert red.get(f"/api/exceptions{path}").status_code == 403
    assert red.get("/api/risk-owners").status_code == 403


def test_auditor_reads_only(auditor, analyst, boss, weak_rule, owner):
    x = accepted(analyst, boss, weak_rule, "rule", owner)
    n = x["number"]
    assert get(auditor, n)["can"] == dict.fromkeys(x["can"], False)
    v = x["versions"][0]["id"]
    r = auditor.get(f"/api/exceptions/{n}/versions/{v}/proof")
    assert r.status_code == 200 and r.content == PDF and "default-src 'none'" in str(r.headers)
    assert auditor.post(f"/api/exceptions/{n}/close", json={"note": "x"}).status_code == 403
    assert auditor.post("/api/risk-owners", json={"name": "X"}).status_code == 403


def test_ak3_to_5_rows_and_filters(analyst, boss, weak_rule, owner, at):
    x = accepted(analyst, boss, weak_rule, "rule", owner, months=3)
    row = ok(analyst.get("/api/exceptions"))[0]
    assert row["code"] == "EX-001" and row["owner"] == "Head of IT"
    assert row["approved_by"] == "boss" and row["residual_risk"] == 3
    assert row["filters"] == ["in_force"] and row["accepted"]
    end = date.fromisoformat(x["end_date"])
    at(days=(end - date.today()).days - 5)
    assert registered(analyst, "ending") == [1]
    at(days=(end - date.today()).days + 1)
    assert registered(analyst, "open_again") == [1] and registered(analyst, "in_force") == []


# ------------------------------------------------------------------ request


def test_ak9_missing_fields_are_named(analyst, weak_rule, owner):
    r = analyst.post(
        "/api/exceptions", json={"kind": "rule", "key": weak_rule["key"], "reason": " "}
    )
    assert r.status_code == 422
    for word in ("reason", "controls", "plan", "fix date", "residual", "owner", "duration"):
        assert word in r.json()["detail"]


def test_ak11_ak13_dates(analyst, weak_rule, owner):
    base = {"kind": "rule", "key": weak_rule["key"]}
    for bad in (
        {"months": 24},
        {"months": 0},
        {"fix_by": (date.today() - timedelta(days=1)).isoformat()},
        {"residual_risk": 6},
    ):
        assert analyst.post("/api/exceptions", json=base | body(owner, **bad)).status_code == 422
    assert registered(analyst) == []


def test_ec16_end_date_at_month_end():
    assert rx.end_after(date(2026, 8, 31), 6) == date(2027, 2, 28)
    assert rx.end_after(date(2027, 11, 30), 3) == date(2028, 2, 29)


def test_ak12_one_exception_per_gap(analyst, admin, weak_rule, owner):
    request(analyst, weak_rule, "rule", owner)
    r = admin.post("/api/exceptions", json={"kind": "rule", "key": weak_rule["key"]} | body(owner))
    assert r.status_code == 409 and "EX-001" in r.json()["detail"]
    assert gap_of(admin, "rule", RULE)["exception"] == 1


def test_ec1_two_requests_at_once(app, admin, analyst, weak_rule, owner):
    out = []
    gate = threading.Barrier(2)

    def go(c):
        gate.wait()
        out.append(
            c.post(
                "/api/exceptions", json={"kind": "rule", "key": weak_rule["key"]} | body(owner)
            ).status_code
        )

    ts = [threading.Thread(target=go, args=(c,)) for c in (admin, analyst)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(out) == [201, 409]
    assert registered(admin) == [1]


def test_ak14_withdraw(analyst, admin, weak_rule, owner):
    n = request(analyst, weak_rule, "rule", owner)["number"]
    assert admin.post(f"/api/exceptions/{n}/withdraw").status_code == 403
    x = ok(analyst.post(f"/api/exceptions/{n}/withdraw"))
    assert x["status"] == "withdrawn" and x["filters"] == ["closed"]
    assert request(admin, weak_rule, "rule", owner)["number"] == 2


def test_ec10_a_rule_without_assessment_is_no_gap(admin, owner):
    admin.patch(f"/api/l3/{RULE}", json={"risk_level": 5, "lifecycle_status": "operational"})
    rows = ok(admin.get("/api/exceptions/gaps", params={"kind": "rule"}))
    assert RULE not in [x["code"] for x in rows]


# ------------------------------------------------------------------ proof and approval


def test_ak15_16_proof(analyst, boss, weak_rule, owner):
    x = request(analyst, weak_rule, "rule", owner)
    n = x["number"]
    assert x["status"] == "needs_proof" and x["blocked"] == "needs_proof"
    approve(boss, x, 409)
    for name, data in (("a.eml", b"From: x"), ("a.vsdx", b"PK\x03\x04"), ("a.pdf", b"MZ")):
        assert (
            analyst.post(f"/api/exceptions/{n}/proof", files={"file": (name, data)}).status_code
            == 422
        )
    x = prove(analyst, n)
    assert x["status"] == "waiting" and x["blocked"] is None
    assert x["request"]["proof"]["filename"] == "mail.pdf"


def test_ak17_only_the_requester_handles_the_proof(analyst, admin, weak_rule, owner):
    n = request(analyst, weak_rule, "rule", owner)["number"]
    r = admin.post(f"/api/exceptions/{n}/proof", files={"file": ("a.pdf", PDF)})
    assert r.status_code == 403
    prove(analyst, n)
    assert admin.delete(f"/api/exceptions/{n}/proof").status_code == 403
    assert ok(analyst.delete(f"/api/exceptions/{n}/proof"))["status"] == "needs_proof"


def test_ak18_nobody_approves_the_own_request(admin, analyst, make_user, weak_rule, owner):
    x = request(admin, weak_rule, "rule", owner)
    x = prove(admin, x["number"])
    assert x["can"]["review"] is False
    approve(admin, x, 403)
    approve(analyst, x, 403)
    approve(make_user("auditor"), x, 403)


def test_ec5_an_analyst_who_became_admin(admin, analyst, weak_rule, owner):
    x = request(analyst, weak_rule, "rule", owner)
    x = prove(analyst, x["number"])
    uid = next(u["id"] for u in admin.get("/api/users").json() if u["username"] == "analyst1")
    ok(admin.patch(f"/api/users/{uid}", json={"role": "admin"}))
    r = analyst.post(
        f"/api/exceptions/{x['number']}/approve",
        json={"revision": x["request"]["revision"], "confirmed": True},
    )
    assert r.status_code in (401, 403)


def test_ak19_approval_needs_the_confirmation(analyst, boss, weak_rule, owner):
    x = request(analyst, weak_rule, "rule", owner)
    x = prove(analyst, x["number"])
    approve(boss, x, 422, confirmed=False)
    assert approve(boss, x)["status"] == "in_force"


def test_ak20_send_back_and_again(analyst, boss, weak_rule, owner):
    x = request(analyst, weak_rule, "rule", owner)
    n = x["number"]
    x = prove(analyst, n)
    url = f"/api/exceptions/{n}/return"
    rev = x["request"]["revision"]
    assert boss.post(url, json={"revision": rev, "note": " "}).status_code == 422
    x = ok(boss.post(url, json={"revision": rev, "note": "Which logs?"}))
    assert x["status"] == "returned" and x["request"]["returned_note"] == "Which logs?"
    assert boss.put(f"/api/exceptions/{n}/request", json=body(owner)).status_code == 403
    x = ok(analyst.put(f"/api/exceptions/{n}/request", json=body(owner, controls="Proxy logs")))
    # the same owner: the proof stays
    assert x["status"] == "waiting" and x["request"]["proof"] and not x["versions"]
    assert approve(boss, x)["versions"][0]["controls"] == "Proxy logs"


def test_ak21_an_approved_version_is_fixed(analyst, boss, admin, weak_rule, owner):
    x = accepted(analyst, boss, weak_rule, "rule", owner)
    n, v = x["number"], x["versions"][0]
    assert v["start_date"] == date.today().isoformat() and v["approved_by"] == "boss"
    assert analyst.put(f"/api/exceptions/{n}/request", json=body(owner)).status_code == 409
    assert analyst.delete(f"/api/exceptions/{n}/proof").status_code == 409
    # AK-43: a later change of the contact does not reach the version
    ok(admin.put(f"/api/risk-owners/{owner['id']}", json={"name": "CIO", "department": "Board"}))
    got = get(analyst, n)["versions"][0]
    assert (got["owner_name"], got["owner_department"]) == ("Head of IT", "IT")


def test_ak22_a_changed_request_is_not_approved(analyst, boss, weak_rule, owner):
    x = request(analyst, weak_rule, "rule", owner)
    seen = prove(analyst, x["number"])
    ok(analyst.put(f"/api/exceptions/{x['number']}/request", json=body(owner, months=12)))
    approve(boss, seen, 409)
    assert get(boss, x["number"])["status"] == "waiting"


def test_ec2_two_admins_approve_at_once(admin, boss, analyst, weak_rule, owner):
    x = request(analyst, weak_rule, "rule", owner)
    x = prove(analyst, x["number"])
    gate, out = threading.Barrier(2), []

    def go(c):
        gate.wait()
        out.append(
            c.post(
                f"/api/exceptions/{x['number']}/approve",
                json={"revision": x["request"]["revision"], "confirmed": True},
            ).status_code
        )

    ts = [threading.Thread(target=go, args=(c,)) for c in (admin, boss)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(out) == [200, 409]
    assert len(get(admin, x["number"])["versions"]) == 1


def test_ak23_single_admin(admin, weak_rule, owner, make_user):
    n = request(admin, weak_rule, "rule", owner)["number"]
    assert get(admin, n)["single_admin"] is True
    make_user("admin", "boss")
    assert get(admin, n)["single_admin"] is False


def test_ec3_requested_end_is_over(analyst, boss, weak_rule, owner, at):
    x = request(analyst, weak_rule, "rule", owner, months=3)
    x = prove(analyst, x["number"])
    at(days=100)
    assert get(boss, x["number"])["blocked"] == "end_passed"
    approve(boss, x, 409)
    late = (date.today() + timedelta(days=150)).isoformat()
    x = ok(
        analyst.put(
            f"/api/exceptions/{x['number']}/request", json=body(owner, months=3, fix_by=late)
        )
    )
    assert approve(boss, x)["status"] == "in_force"


def test_ec4_take_over(admin, analyst, make_user, weak_rule, owner):
    x = request(analyst, weak_rule, "rule", owner)
    n = x["number"]
    prove(analyst, n)
    other = make_user("analyst", "nina")
    assert other.post(f"/api/exceptions/{n}/take-over").status_code == 409
    uid = next(u["id"] for u in admin.get("/api/users").json() if u["username"] == "analyst1")
    ok(admin.patch(f"/api/users/{uid}", json={"active": False}))
    assert [w["mine"] for w in other.get("/api/exceptions/work").json()["items"]] == [False]
    x = ok(other.post(f"/api/exceptions/{n}/take-over"))
    assert x["requested_by"] == "nina" and x["request"]["proof"]
    assert approve(admin, x)["status"] == "in_force"


def test_ec6_another_owner_drops_the_proof(analyst, admin, weak_rule, owner):
    n = request(analyst, weak_rule, "rule", owner)["number"]
    prove(analyst, n)
    cfo = ok(admin.post("/api/risk-owners", json={"name": "CFO"}), 201)["owners"][0]
    x = ok(analyst.put(f"/api/exceptions/{n}/request", json=body(cfo)))
    assert x["status"] == "needs_proof" and x["owner"] == "CFO"


def test_ec9_gap_fixed_before_approval(analyst, admin, boss, weak_rule, owner):
    x = request(analyst, weak_rule, "rule", owner)
    x = prove(analyst, x["number"])
    ok(admin.patch(f"/api/l3/{RULE}", json={"implementation": 0.9}))
    assert get(boss, x["number"])["blocked"] == "fixed"
    approve(boss, x, 409)


def test_ec15_storage_full(settings, analyst, weak_rule, owner):
    n = request(analyst, weak_rule, "rule", owner)["number"]
    settings.evidence_max_total_mb = 1
    big = PDF + b"x" * (1024 * 1024)
    r = analyst.post(f"/api/exceptions/{n}/proof", files={"file": ("a.pdf", big)})
    assert r.status_code == 413 and "full" in r.text
    assert get(analyst, n)["status"] == "needs_proof"


# ------------------------------------------------------------------ renewal and end


def test_ak24_to_27_renewal(analyst, boss, weak_rule, owner, at):
    x = accepted(analyst, boss, weak_rule, "rule", owner, months=12)
    n = x["number"]
    url = f"/api/exceptions/{n}/request"
    later = (date.today() + timedelta(days=500)).isoformat()
    assert analyst.post(url, json=body(owner)).status_code == 409  # too early
    end = date.fromisoformat(x["end_date"])
    now = at(days=(end - date.today()).days - 40)
    x = ok(analyst.post(url, json=body(owner, months=6, fix_by=later)))
    # the approved version goes on while the renewal waits
    assert x["status"] == "in_force" and x["request_status"] == "needs_proof"
    assert x["end_date"] == end.isoformat() and set(x["filters"]) == {"in_force", "approval"}
    assert x["total_from"] and x["total_to"] == x["request"]["end_date"]
    x = approve(boss, prove(analyst, n, "second.pdf"))
    new, old = x["versions"]
    assert (new["number"], old["number"]) == (2, 1)
    assert new["start_date"] == old["ended_on"] == now.isoformat()
    assert old["proof"]["filename"] == "mail.pdf" and old["approved_by"] == "boss"


def test_ec7_expiry_while_the_renewal_waits(analyst, boss, weak_rule, owner, at):
    x = accepted(analyst, boss, weak_rule, "rule", owner, months=3)
    n, end = x["number"], date.fromisoformat(x["end_date"])
    at(days=(end - date.today()).days)
    later = (date.today() + timedelta(days=500)).isoformat()
    ok(analyst.post(f"/api/exceptions/{n}/request", json=body(owner, fix_by=later)))
    assert get(analyst, n)["accepted"]  # valid through the end date
    at(days=(end - date.today()).days + 1)
    x = get(analyst, n)
    assert x["status"] == "expired" and not x["accepted"]
    x = ok(analyst.post(f"/api/exceptions/{n}/withdraw"))
    assert x["status"] == "expired" and x["request"] is None  # only the renewal is gone


def test_ak28_close(analyst, boss, weak_rule, owner):
    x = request(analyst, weak_rule, "rule", owner)
    n = x["number"]
    assert analyst.post(f"/api/exceptions/{n}/close", json={"note": "x"}).status_code == 409
    approve(boss, prove(analyst, n))
    assert analyst.post(f"/api/exceptions/{n}/close", json={"note": ""}).status_code == 422
    x = ok(analyst.post(f"/api/exceptions/{n}/close", json={"note": "Agent is out"}))
    assert x["status"] == "closed" and x["ended_note"] == "Agent is out"
    assert analyst.post(f"/api/exceptions/{n}/request", json=body(owner)).status_code == 409


def test_ak29_revoke(analyst, boss, weak_rule, owner):
    n = accepted(analyst, boss, weak_rule, "rule", owner)["number"]
    url = f"/api/exceptions/{n}/revoke"
    assert analyst.post(url, json={"note": "x"}).status_code == 403
    assert boss.post(url, json={"note": " "}).status_code == 422
    x = ok(boss.post(url, json={"note": "New attack wave"}))
    assert x["status"] == "revoked" and not x["accepted"]
    assert ok(analyst.get("/api/exceptions/live")) == []


def test_ak30_expiry_does_not_need_a_job(app, analyst, boss, weak_rule, owner, at):
    x = accepted(analyst, boss, weak_rule, "rule", owner, months=3)
    end = date.fromisoformat(x["end_date"])
    at(days=(end - date.today()).days + 1)
    with app.state.sessionmaker() as db:
        assert rx.active(db) == {}  # before anything was written
    kinds = [e["kind"] for e in get(analyst, x["number"])["events"]]
    assert kinds.count("expired") == 1
    assert [e["kind"] for e in get(analyst, x["number"])["events"]] == kinds  # logged once


def test_ak49_no_delete(admin, analyst, boss, weak_rule, owner):
    n = accepted(analyst, boss, weak_rule, "rule", owner)["number"]
    assert admin.delete(f"/api/exceptions/{n}").status_code == 405


# ------------------------------------------------------------------ findings


def finding(client, scope):
    rows = ok(client.get("/api/exceptions/gaps", params={"kind": "test"}))
    return next(x for x in rows if x["gap"]["scope"] == scope)


def test_ak31_36_finding(analyst, boss, scopes, owner):  # noqa: F811
    quick(analyst, outcome="not_detected")
    x = accepted(analyst, boss, finding(analyst, "Windows"), "test", owner)
    # EC-11: the other scope is a gap of its own
    assert [g["scope"] for g in analyst.get("/api/test-gaps").json()] == ["Linux"]
    assert analyst.get("/api/test-gaps/count").json() == {"open": 1}
    g = next(g for g in analyst.get("/api/test-gaps?accepted=true").json() if g["accepted"])
    assert g["exception"] == 1 and g["accepted_until"] == x["end_date"]
    quick(analyst, outcome="alerted", scopes=("Linux",), days_ago=0)
    assert get(analyst, 1)["status"] == "in_force"
    quick(analyst, outcome="logged", days_ago=0, hour=0)
    x = get(analyst, 1)
    assert x["status"] == "reopened" and "only logged" in x["reopened_note"]
    assert x["reopened_at"] and registered(analyst, "open_again") == [1]
    assert "Windows" in [g["scope"] for g in analyst.get("/api/test-gaps").json()]
    # a renewal closes the question again
    x = ok(analyst.post("/api/exceptions/1/request", json=body(owner)))
    x = approve(boss, prove(analyst, 1))
    assert x["status"] == "in_force" and x["reopened_at"] is None
    assert "Windows" not in [g["scope"] for g in analyst.get("/api/test-gaps").json()]


def test_ak31_rule_reopens_on_a_failed_test(analyst, boss, weak_rule, owner):
    accepted(analyst, boss, weak_rule, "rule", owner)
    quick(analyst, rule=RULE2, scopes=(), outcome="not_detected")
    assert get(analyst, 1)["status"] == "in_force"  # another rule
    quick(analyst, scopes=(), outcome="not_detected")
    assert get(analyst, 1)["status"] == "reopened"


def test_ak32_higher_risk_reopens(admin, analyst, boss, weak_rule, owner):
    accepted(analyst, boss, weak_rule, "rule", owner)
    ok(admin.patch(f"/api/l3/{RULE}", json={"risk_level": 2}))
    assert get(analyst, 1)["status"] == "in_force"
    ok(admin.patch(f"/api/l3/{RULE}", json={"risk_level": 4}))
    x = get(analyst, 1)
    assert x["status"] == "reopened" and "from 3 to 4" in x["reopened_note"]


def test_ec8_reopened_while_the_renewal_waits(admin, analyst, boss, weak_rule, owner, at):
    x = accepted(analyst, boss, weak_rule, "rule", owner, months=3)
    at(days=(date.fromisoformat(x["end_date"]) - date.today()).days - 10)
    later = (date.today() + timedelta(days=500)).isoformat()
    ok(analyst.post("/api/exceptions/1/request", json=body(owner, fix_by=later)))
    ok(admin.patch(f"/api/l3/{RULE}", json={"risk_level": 5}))
    x = get(analyst, 1)
    assert x["status"] == "reopened" and x["request_status"] == "returned"
    assert "from 3 to 5" in x["request"]["returned_note"]
    assert x["request"]["returned_by"] == "Vulcan UCF"


def test_ak34_fixed_gap_is_only_suggested_to_close(admin, analyst, boss, weak_rule, owner):
    accepted(analyst, boss, weak_rule, "rule", owner)
    assert get(analyst, 1)["now"]
    ok(admin.patch(f"/api/l3/{RULE}", json={"implementation": 0.9}))
    x = get(analyst, 1)
    assert x["status"] == "in_force" and x["now"] is None and not x["gone"]


def test_ak37_no_score_changes(admin, analyst, boss, weak_rule, owner):
    def values():
        s = admin.get("/api/scores").json()
        return s, admin.get("/api/growth/gaps").json(), admin.get("/api/drivers/coverage").json()

    before = values()
    accepted(analyst, boss, weak_rule, "rule", owner)
    c = ok(admin.get("/api/exceptions/gaps", params={"kind": "control"}))
    if c:
        accepted(analyst, boss, c[0], "control", owner)
    assert values() == before


def test_ak45_deleted_rule(admin, analyst, boss, weak_rule, owner):
    accepted(analyst, boss, weak_rule, "rule", owner)
    assert admin.delete(f"/api/l3/{RULE}").status_code in (200, 204)
    x = get(analyst, 1)
    assert x["gone"] and x["subject_code"] == RULE and x["versions"][0]["proof"]
    assert not x["can"]["request"] and x["can"]["close"]
    assert ok(analyst.get("/api/exceptions/live")) == []
    # a new rule that gets the id of the deleted one has no exception
    l2 = RULE.rsplit("-", 1)[0]
    ok(admin.post("/api/l3", json={"code": f"{l2}-77", "name": "New"}), 201)
    with admin.app.state.sessionmaker() as db:
        rid = db.scalar(select(L3UseCase.id).where(L3UseCase.code == f"{l2}-77"))
        assert rx.live_for(db, "rule", str(rid)) is None


def test_ak45_deleted_finding(app, analyst, boss, scopes, owner):  # noqa: F811
    t = quick(analyst, outcome="not_detected")
    accepted(analyst, boss, finding(analyst, "Windows"), "test", owner)
    with app.state.sessionmaker() as db:
        db.delete(db.get(TestCase, t["id"]))
        db.commit()
    assert get(analyst, 1)["gone"]


# ------------------------------------------------------------------ the other kinds


def test_ak10_technique(analyst, boss, admin):
    def state(tid):
        s = analyst.get("/api/attack/suggestions").json()["techniques"]
        return next(t for t in s if t["id"] == tid)

    gap = gap_of(analyst, "technique", TECH)
    r = analyst.post(
        "/api/exceptions", json={"kind": "technique", "key": TECH, "reason": "x", "months": 3}
    )
    assert r.status_code == 422  # 6 or 12 months
    x = request(analyst, gap, "technique")
    assert x["status"] == "waiting" and state(TECH)["snooze"] is None
    assert (
        analyst.post("/api/exceptions/1/proof", files={"file": ("a.pdf", PDF)}).status_code == 409
    )
    x = approve(boss, x)
    z = state(TECH)["snooze"]
    assert z["exception"] == 1 and z["until"] == x["end_date"]
    assert x["total_from"] is None
    # a rule for the technique: closing is suggested
    ok(
        admin.post("/api/l3", json={"code": "AO-CRE-92", "name": "K", "attack_techniques": [TECH]}),
        201,
    )
    assert get(analyst, 1)["now"] is None


def test_ec14_technique_no_longer_known(analyst, boss, monkeypatch):
    approve(boss, request(analyst, gap_of(analyst, "technique", TECH), "technique"))
    known = attack.resolve
    monkeypatch.setattr(attack, "resolve", lambda t: None if t == TECH else known(t))
    x = get(analyst, 1)
    assert x["gone"] and x["subject_title"]


def interview(client, system, *threats):
    iv = start(client, system["id"])
    iv = save(client, iv, components=[component(threats=threats)])
    p = [{"l2_id": x["l2_id"], "reason": "no"} for x in iv["view"]["proposals"]]
    if p:
        iv = save(client, iv, removed=p)
    return complete(client, iv)


def test_threat_from_request_to_reopening(analyst, boss, admin):  # AK-32, AK-42, EC-12, EC-13
    s = new_system(analyst, owner_name="Paula Pay", owner_department="Payments")
    interview(analyst, s, threat("tampering", likelihood=3, impact=4))
    rows = ok(analyst.get("/api/exceptions/gaps", params={"kind": "threat"}))
    assert len(rows) == 1 and rows[0]["gap"]["score"] == 12
    key = rows[0]["key"]
    g = ok(analyst.get("/api/exceptions/gap", params={"kind": "threat", "key": key}))
    assert g["owner"]["name"] == "Paula Pay" and g["owner"]["origin"] == "system"
    before = analyst.get(f"/api/systems/{s['id']}").json()["gaps"]
    data = body({"id": None}) | {"owner_inherited": True}
    x = ok(analyst.post("/api/exceptions", json={"kind": "threat", "key": key} | data), 201)
    x = approve(boss, prove(analyst, x["number"]))
    assert x["owner"] == "Paula Pay"
    assert analyst.get(f"/api/systems/{s['id']}").json()["gaps"] == before - 1
    interview(analyst, s, threat("tampering", likelihood=3, impact=4))
    assert get(analyst, 1)["status"] == "in_force"
    interview(analyst, s, threat("tampering", likelihood=4, impact=5))
    x = get(analyst, 1)
    assert x["status"] == "reopened" and "20 instead of 12" in x["reopened_note"]
    assert analyst.get("/api/exceptions/work").json()["open_again"] == 1
    ok(admin.patch(f"/api/systems/{s['id']}", json={**system_body(s), "archived": True}))
    w = analyst.get("/api/exceptions/work").json()
    assert w == {"items": [], "ending": 0, "open_again": 0}
    assert registered(analyst) == [1]


def system_body(s):
    keys = "name description owner_name owner_department criticality"
    return {k: s[k] for k in keys.split()}


def test_log_source(admin, analyst, boss, owner):
    ok(admin.post("/api/references/log_source", json={"name": "Badge reader"}), 201)
    gap = gap_of(analyst, "log_source", "Badge reader")
    assert gap["gap"]["check"] == "never"
    ok(analyst.put(f"/api/log-sources/{gap['key']}/profile", json={"owner": "Facility team"}))
    q = {"kind": "log_source", "key": gap["key"]}
    g = ok(analyst.get("/api/exceptions/gap", params=q))
    assert g["owner"] == {
        "id": None, "name": "Facility team", "department": "", "email": None,
        "origin": "log_source", "of": "Badge reader",
    }  # fmt: skip
    accepted(analyst, boss, gap, "log_source", owner)
    checks = {k: {"result": "ok"} for k in ("intake", "configuration", "filtering")}
    checks["responsibilities"] = {"result": "na"}
    ok(analyst.post(f"/api/log-sources/{gap['key']}/verify", json={"checks": checks}), 201)
    assert get(analyst, 1)["now"] is None
    live = ok(analyst.get("/api/exceptions/live"))[0]
    assert live["log_source_id"] == int(gap["key"]) and live["accepted"]


def test_control_and_owner_defaults(admin, analyst, boss, owner):  # AK-41, AK-42
    src = ok(admin.post("/api/compliance", json={"name": "ISO 27001"}), 201)["id"]
    ok(
        admin.post(f"/api/compliance/{src}/drivers", json={"ref": "8.16", "name": "Monitoring"}),
        201,
    )
    gap = gap_of(analyst, "control", "ISO 27001 8.16")
    q = {"kind": "control", "key": gap["key"]}
    assert ok(analyst.get("/api/exceptions/gap", params=q))["owner"] is None  # EC-17
    cfo = next(
        o
        for o in ok(admin.post("/api/risk-owners", json={"name": "CFO"}), 201)["owners"]
        if o["name"] == "CFO"
    )
    ok(admin.put("/api/risk-owner-defaults", json={"defaults": {"other": owner["id"]}}))
    assert ok(analyst.get("/api/exceptions/gap", params=q))["owner"]["origin"] == "other"
    ok(admin.put("/api/risk-owner-defaults", json={"defaults": {f"source:{src}": cfo["id"]}}))
    o = ok(analyst.get("/api/exceptions/gap", params=q))["owner"]
    assert (o["name"], o["origin"], o["of"]) == ("CFO", "source", "ISO 27001")
    accepted(analyst, boss, gap, "control", cfo)
    assert admin.delete(f"/api/compliance/{src}").status_code == 204
    assert get(analyst, 1)["gone"]
    keys = [d["key"] for d in ok(admin.get("/api/risk-owners"))["defaults"]]
    assert f"source:{src}" not in keys


# ------------------------------------------------------------------ risk owners


def test_ak40_ak43_risk_owners(admin, analyst, boss, weak_rule, owner):
    assert analyst.post("/api/risk-owners", json={"name": "head of it"}).status_code == 409
    assert analyst.post("/api/risk-owners", json={"name": " "}).status_code == 422
    l1 = next(d for d in ok(admin.get("/api/risk-owners"))["defaults"] if d["label"][:2] == "PV")
    ok(analyst.put("/api/risk-owner-defaults", json={"defaults": {l1["key"]: owner["id"]}}))
    q = {"kind": "rule", "key": weak_rule["key"]}
    assert ok(analyst.get("/api/exceptions/gap", params=q))["owner"]["origin"] == "l1"
    accepted(analyst, boss, weak_rule, "rule", owner)
    out = ok(analyst.delete(f"/api/risk-owners/{owner['id']}"))
    assert [(o["name"], o["active"]) for o in out["owners"]] == [("Head of IT", False)]
    assert all(d["owner_id"] is None for d in out["defaults"])
    free = ok(analyst.post("/api/risk-owners", json={"name": "Unused"}), 201)["owners"][-1]
    out = ok(analyst.delete(f"/api/risk-owners/{free['id']}"))
    assert [o["name"] for o in out["owners"]] == ["Head of IT"]


# ------------------------------------------------------------------ work, history, export


def test_ak38_ak39_work(analyst, admin, boss, weak_rule, owner, at):
    def mine(c):
        return [i["task"] for i in ok(c.get("/api/exceptions/work"))["items"] if i["mine"]]

    x = request(analyst, weak_rule, "rule", owner, months=3)
    assert mine(analyst) == ["proof"] and mine(admin) == []
    x = prove(analyst, 1)
    assert mine(analyst) == [] and mine(admin) == ["approve"] and mine(boss) == ["approve"]
    x = approve(boss, x)
    assert mine(analyst) == mine(admin) == []
    end = (date.fromisoformat(x["end_date"]) - date.today()).days
    at(days=end - 20)
    w = ok(analyst.get("/api/exceptions/work"))
    assert mine(analyst) == ["ending"] and not w["items"][0]["urgent"] and w["ending"] == 1
    at(days=end - 7)
    assert ok(analyst.get("/api/exceptions/work"))["items"][0]["urgent"]
    at(days=end + 1)
    assert mine(analyst) == ["expired"]
    assert ok(analyst.get("/api/exceptions/work"))["open_again"] == 1


def test_ak46_history_and_audit(app, analyst, boss, weak_rule, owner, at):
    x = accepted(analyst, boss, weak_rule, "rule", owner, months=3)
    at(days=(date.fromisoformat(x["end_date"]) - date.today()).days + 1)
    x = get(analyst, 1)
    assert [(e["kind"], e["username"]) for e in x["events"]] == [
        ("expired", "Vulcan UCF"),
        ("approved", "boss"),
        ("proof_added", "analyst1"),
        ("requested", "analyst1"),
    ]
    with app.state.sessionmaker() as db:
        rows = db.execute(
            select(AuditLog.action, AuditLog.username)
            .where(AuditLog.entity == "exception")
            .order_by(AuditLog.id.desc())
        ).all()
    assert [tuple(r) for r in rows] == [(e["kind"], e["username"]) for e in x["events"]]


def test_ak47_ak48_export(admin, analyst, boss, weak_rule, owner):
    x = accepted(analyst, boss, weak_rule, "rule", owner, reason="=HYPERLINK(1)")
    ok(boss.post("/api/exceptions/1/revoke", json={"note": "no"}))
    x2 = accepted(analyst, boss, weak_rule, "rule", owner)
    today = date.today().isoformat()

    def lines(**q):
        q = {"from": today, "to": today} | q
        r = admin.get("/api/exceptions/report.csv", params=q)
        assert r.status_code == 200, r.text
        return list(csv.DictReader(io.StringIO(r.content.decode("utf-8-sig"))))

    rows = lines()
    assert [(r["exception"], r["status_today"]) for r in rows] == [
        ("EX-001", "Revoked"),
        ("EX-002", "In force"),
    ]
    r = rows[0]
    assert r["reason"] == "'=HYPERLINK(1)" and r["risk_owner"] == "Head of IT"
    assert r["proof_file"] == "mail.pdf" and len(r["proof_sha256"]) == 64
    assert (r["requested_by"], r["approved_by"]) == ("analyst1", "boss")
    assert (r["valid_from"], r["valid_to"]) == (today, today)
    assert "30 %" in r["gap_details"]
    assert [r["exception"] for r in lines(closed=False)] == ["EX-002"]
    y = (date.today() - timedelta(days=1)).isoformat()
    assert lines(**{"from": y, "to": y}) == []
    assert admin.get(f"/api/exceptions/report.csv?from={today}&to={y}").status_code == 422
    for q in (f"from={today}&to={today}", f"from={y}&to={y}"):
        r = admin.get(f"/api/exceptions/report.pdf?{q}")
        assert r.status_code == 200 and r.content.startswith(b"%PDF")
    assert x["number"] == 1 and x2["number"] == 2


def test_ak50_json_export(admin, analyst, boss, weak_rule, owner):
    accepted(analyst, boss, weak_rule, "rule", owner)
    out = ok(admin.get("/api/export/json"))
    assert out["risk_owners"][0]["name"] == "Head of IT"
    e = out["exceptions"][0]
    assert e["number"] == "EX-001" and e["status"] == "in_force"
    p = e["versions"][0]["proof"]
    assert p["filename"] == "mail.pdf" and "data" not in p
    assert [h["kind"] for h in e["history"]] == ["requested", "proof_added", "approved"]


# ------------------------------------------------------------------ data from before


def test_ak51_to_53_takeover(app, settings, analyst, boss, scopes, owner, at):  # noqa: F811
    t = quick(analyst, outcome="not_detected")
    t2 = quick(analyst, outcome="logged", rule=RULE2, scopes=(), technique="T1003")
    before = datetime.now(UTC) + timedelta(seconds=1)
    with app.state.sessionmaker() as db:
        rule = db.scalar(select(L3UseCase.id).where(L3UseCase.code == RULE))
        rule2 = db.scalar(select(L3UseCase.id).where(L3UseCase.code == RULE2))
        db.add(
            GapAcceptance(
                l3_id=rule, technique="T1059.001", scope="Windows", test_id=t["id"],
                reason="legacy hosts", accepted_by="analyst1", accepted_at=before,
            )
        )  # fmt: skip
        # accepted before the last result: open again already, so not taken over
        db.add(
            GapAcceptance(
                l3_id=rule2, technique="T1003", scope="", test_id=t2["id"], reason="old",
                accepted_by="x", accepted_at=before - timedelta(days=9),
            )
        )  # fmt: skip
        db.add(SuggestionSnooze(technique=TECH, until=None, reason="No AD", created_by="analyst1"))
        db.add(
            SuggestionSnooze(
                technique="T1003", until=date.today() + timedelta(9), reason="later", created_by="x"
            )
        )
        db.execute(delete(AppSetting).where(AppSetting.key == rx.IMPORTED))
        db.commit()
        assert rx.import_old(db, settings) == 2
        assert rx.import_old(db, settings) == 0  # once
        assert db.get(SuggestionSnooze, "T1003") is not None  # postponed: stays
    rows = {r["kind"]: r for r in ok(analyst.get("/api/exceptions"))}
    limit = (date.today() + timedelta(days=90)).isoformat()
    for r in rows.values():
        assert r["filters"] == ["review"] and r["accepted"] and r["end_date"] == limit
    assert "Windows" not in [g["scope"] for g in analyst.get("/api/test-gaps").json()]
    x = get(analyst, rows["test"]["number"])
    v = x["versions"][0]
    assert (v["reason"], v["requested_by"]) == ("legacy hosts", "analyst1")
    assert v["approved_by"] is None
    # AK-52: a technique only needs another admin
    y = get(boss, rows["technique"]["number"])
    assert y["can"]["review"] and approve(boss, y)["status"] == "in_force"
    # AK-53: whoever completes a finding is its requester
    n = x["number"]
    x = ok(boss.post(f"/api/exceptions/{n}/request", json=body(owner)))
    assert x["requested_by"] == "boss" and x["status"] == "needs_proof" and x["accepted"]
    at(days=91)
    assert "Windows" in [g["scope"] for g in analyst.get("/api/test-gaps").json()]


def test_takeover_of_an_unknown_requester(app, settings, admin, boss):
    with app.state.sessionmaker() as db:
        db.add(SuggestionSnooze(technique=TECH, until=None, reason="No AD", created_by="ghost"))
        db.execute(delete(AppSetting).where(AppSetting.key == rx.IMPORTED))
        db.commit()
        rx.import_old(db, settings)
    x = get(admin, 1)
    # completing it with other words makes the editor the requester
    x = ok(admin.put("/api/exceptions/1/request", json={"reason": "No domain", "months": 6}))
    assert x["requested_by"] == "admin" and x["status"] == "waiting"
    approve(admin, x, 403)
    assert approve(boss, x)["versions"][0]["reason"] == "No domain"
    with app.state.sessionmaker() as db:
        assert db.scalar(select(RiskException.live_key)) == f"technique:{TECH}"
        assert len(list(db.scalars(select(RiskExceptionVersion)))) == 2
