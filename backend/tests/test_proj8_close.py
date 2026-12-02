# ruff: noqa: E501, F811
"""PROJ-8: close a test once red and blue are done.

Test names carry the acceptance criterion (AK-n) of features/PROJ-8-test-abschliessen.
"""

from tests.test_proj4_rounds import analyst, auditor, blue, detail, red, scopes, setup  # noqa: F401

LOCKED = "This test is closed"


def done(analyst, tid, outcome="alerted"):
    red(analyst, tid, 1)
    return blue(analyst, tid, 1, outcome)


def test_ak1_close_only_when_red_and_blue_are_done(analyst, setup):  # AK-1
    tid = setup["t"]["id"]
    assert detail(analyst, tid)["can_close"] is False
    r = analyst.post(f"/api/tests/{tid}/close")
    assert r.status_code == 409 and "executed" in r.text
    red(analyst, tid, 1)  # red done, blue not yet
    assert analyst.post(f"/api/tests/{tid}/close").status_code == 409
    blue(analyst, tid, 1, "not_detected")
    d = detail(analyst, tid)
    assert d["can_close"] is True and d["closed"] is False
    d = analyst.post(f"/api/tests/{tid}/close").json()
    assert d["closed"] is True and d["closed_by"].startswith("analyst") and d["closed_at"]
    assert d["can_close"] is False and d["can_reopen"] is True
    # closing twice is refused
    assert analyst.post(f"/api/tests/{tid}/close").status_code == 409


def test_ak1_a_round_that_cannot_be_executed_can_be_closed(analyst, setup):  # AK-1
    tid = setup["t"]["id"]
    red(analyst, tid, 1, status="not_executable")
    assert analyst.post(f"/api/tests/{tid}/close").status_code == 200


def test_ak1_red_team_and_auditor_cannot_close(analyst, auditor, setup):  # AK-1
    tid = setup["t"]["id"]
    done(analyst, tid)
    assert setup["rt"].post(f"/api/tests/{tid}/close").status_code in (401, 403)
    assert auditor.post(f"/api/tests/{tid}/close").status_code in (401, 403)
    assert detail(setup["rt"], tid)["can_close"] is False


def test_ak2_a_closed_test_is_locked(analyst, setup):  # AK-2
    tid, rt = setup["t"]["id"], setup["rt"]
    done(analyst, tid)
    analyst.post(f"/api/tests/{tid}/close")
    calls = [
        analyst.post(f"/api/tests/{tid}/rounds"),
        analyst.put(f"/api/tests/{tid}/rounds/1/blue", json={"outcome": "blocked"}),
        rt.put(
            f"/api/tests/{tid}/rounds/1/red",
            json={"exec_status": "executed", "started_at": "2026-01-01T00:00:00Z"},
        ),
        analyst.post(f"/api/tests/{tid}/comments", json={"text": "late", "round_number": None}),
        analyst.put(
            f"/api/tests/{tid}", json={"title": "Renamed", "technique": "T1059", "links": []}
        ),
        analyst.post(
            f"/api/tests/{tid}/attachments",
            files={"file": ("a.pdf", b"%PDF-1.4\n%%EOF", "application/pdf")},
        ),
    ]
    for r in calls:
        assert r.status_code == 409 and LOCKED in r.text, (r.request.url, r.status_code, r.text)
    d = detail(analyst, tid)
    assert not d["can_open_round"] and not d["can_comment"] and not d["can_edit_definition"]
    assert not d["can_record_red"] and not d["can_record_blue"] and not d["can_delete"]
    assert not d["rounds"][0]["can_record_red"] and not d["rounds"][0]["can_record_blue"]


def test_ak3_reopen_unlocks_the_test(analyst, setup):  # AK-3
    tid = setup["t"]["id"]
    assert analyst.post(f"/api/tests/{tid}/reopen").status_code == 409  # not closed
    done(analyst, tid, "not_detected")
    analyst.post(f"/api/tests/{tid}/close")
    assert setup["rt"].post(f"/api/tests/{tid}/reopen").status_code in (401, 403)
    d = analyst.post(f"/api/tests/{tid}/reopen").json()
    assert d["closed"] is False and d["closed_by"] is None and d["can_open_round"] is True
    assert analyst.post(f"/api/tests/{tid}/rounds").status_code == 201


def test_ak4_history_and_audit(admin, analyst, setup):  # AK-4
    tid = setup["t"]["id"]
    done(analyst, tid)
    analyst.post(f"/api/tests/{tid}/close")
    analyst.post(f"/api/tests/{tid}/reopen")
    kinds = [(e["kind"], e["side"]) for e in detail(analyst, tid)["events"]]
    assert ("test_closed", "system") in kinds and ("test_reopened", "system") in kinds
    # the red team sees both even while the blue side is hidden
    red_kinds = [e["kind"] for e in detail(setup["rt"], tid)["events"]]
    assert "test_closed" in red_kinds and "test_reopened" in red_kinds
    actions = [x["action"] for x in admin.get("/api/audit", params={"entity": "test"}).json()]
    assert "close" in actions and "reopen" in actions


def test_ak5_tests_of_a_closed_campaign_count_as_closed(analyst, setup):  # AK-5
    tid, cid = setup["t"]["id"], setup["c"]["id"]
    done(analyst, tid)
    assert (
        analyst.post(f"/api/campaigns/{cid}/status", json={"status": "closed"}).status_code == 200
    )
    d = detail(analyst, tid)
    assert d["closed"] is True and d["closed_by"] is None
    assert d["can_close"] is False and d["can_reopen"] is False


def test_ak6_progress_counts_closed_tests_and_turns_count_ready(analyst, setup):  # AK-6
    c, tid = setup["c"], setup["t"]["id"]
    done(analyst, tid)
    row = analyst.get(f"/api/campaigns/{c['id']}").json()
    assert row["progress"] == 0 and row["turns"] == {"red": 0, "blue": 0, "ready": 1}
    analyst.post(f"/api/tests/{tid}/close")
    row = analyst.get(f"/api/campaigns/{c['id']}").json()
    assert row["progress"] == 1 and row["turns"] == {"red": 0, "blue": 0, "ready": 0}
    assert row["test_cases"][0]["closed"] is True
