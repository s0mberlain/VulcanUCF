# ruff: noqa: E501, F811
"""Issue #115: a reopened test is fully editable, and a round can go back to red or blue."""

from tests.test_proj3_tests import campaign, red_user
from tests.test_proj4_rounds import analyst, auditor, blue, detail, red, scopes, setup  # noqa: F401

DEF = {"title": "PowerShell", "technique": "T1059.001"}


def done(client, tid, outcome="alerted"):
    red(client, tid, 1)
    return blue(client, tid, 1, outcome)


def test_definition_change_after_reopen_is_logged_with_old_values(analyst, setup):
    tid = setup["t"]["id"]
    done(analyst, tid)
    analyst.post(f"/api/tests/{tid}/close")
    analyst.post(f"/api/tests/{tid}/reopen")
    d = detail(analyst, tid)
    assert d["can_edit_definition"]
    links = [{"l3_code": x["l3_code"], "scopes": x["scopes"]} for x in d["links"]]
    r = analyst.put(
        f"/api/tests/{tid}",
        json=DEF
        | {
            "description": "Round 2: **new** variant",
            "links": links,
            "expected_version": d["version"],
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["description"] == "Round 2: **new** variant"
    ev = [e for e in detail(analyst, tid)["events"] if e["kind"] == "definition_changed"]
    assert len(ev) == 1 and ev[0]["side"] == "system" and ev[0]["round_number"] == 1
    assert ev[0]["data"] == {"fields": ["description"], "old": {"description": ""}}
    # saving without a change adds no entry
    d = detail(analyst, tid)
    analyst.put(f"/api/tests/{tid}", json=DEF | {"description": d["description"], "links": links})
    assert (
        len([e for e in detail(analyst, tid)["events"] if e["kind"] == "definition_changed"]) == 1
    )
    # the red team sees the entry too
    assert any(e["kind"] == "definition_changed" for e in detail(setup["rt"], tid)["events"])


def test_red_team_edits_its_own_test_after_a_result_but_not_others(admin, analyst, app):
    rid, rt = red_user(admin, app)
    c = campaign(analyst, "purple", [rid])
    analyst.post(f"/api/campaigns/{c['id']}/status", json={"status": "running"})
    own = rt.post(
        f"/api/campaigns/{c['id']}/tests", json={"title": "mine", "technique": "T1003"}
    ).json()
    done(analyst, own["id"])
    analyst.post(f"/api/tests/{own['id']}/close")
    assert detail(rt, own["id"])["can_edit_definition"] is False
    assert (
        rt.put(f"/api/tests/{own['id']}", json={"title": "x", "technique": "T1003"}).status_code
        == 409
    )
    analyst.post(f"/api/tests/{own['id']}/reopen")
    assert detail(rt, own["id"])["can_edit_definition"] is True
    r = rt.put(
        f"/api/tests/{own['id']}", json={"title": "mine", "technique": "T1003", "description": "v2"}
    )
    assert r.status_code == 200 and r.json()["description"] == "v2"
    other = analyst.post(
        f"/api/campaigns/{c['id']}/tests", json={"title": "blue", "technique": "T1003"}
    ).json()
    assert (
        rt.put(f"/api/tests/{other['id']}", json={"title": "x", "technique": "T1003"}).status_code
        == 403
    )


def test_back_to_blue_clears_the_outcome_and_keeps_the_draft(admin, analyst, setup):
    tid = setup["t"]["id"]
    assert detail(analyst, tid)["can_back_to_blue"] is False
    done(analyst, tid, "not_detected")
    d = detail(analyst, tid)
    assert d["can_back_to_blue"] and d["can_back_to_red"] and d["outcome"] == "not_detected"
    r = analyst.post(f"/api/tests/{tid}/rounds/1/back", json={"side": "blue"})
    assert r.status_code == 200, r.text
    d = r.json()
    r1 = d["rounds"][0]
    assert r1["outcome"] is None and r1["state"] == "waiting" and r1["blue_notes"] == "b"
    assert r1["exec_status"] == "executed" and d["outcome"] is None and d["status"] == "waiting"
    assert d["can_back_to_blue"] is False and d["can_close"] is False
    assert any(
        e["kind"] == "back_to_blue" and e["data"]["old"] == "not_detected" for e in d["events"]
    )
    # hidden campaign: the red team does not see the entry
    assert not any(e["kind"] == "back_to_blue" for e in detail(setup["rt"], tid)["events"])
    blue(analyst, tid, 1, "alerted")
    assert detail(analyst, tid)["outcome"] == "alerted"
    actions = [x["action"] for x in admin.get("/api/audit", params={"entity": "test"}).json()]
    assert "back_to_blue" in actions


def test_back_to_red_lets_the_red_team_record_again(analyst, setup):
    tid, rt = setup["t"]["id"], setup["rt"]
    done(analyst, tid)
    d = analyst.post(f"/api/tests/{tid}/rounds/1/back", json={"side": "red"}).json()
    r1 = d["rounds"][0]
    assert r1["exec_status"] == "not_run" and r1["outcome"] is None and r1["state"] == "open"
    assert r1["started_at"] is not None and r1["red_notes"] == "n"  # kept as the red team's draft
    assert d["can_back_to_red"] is False and d["can_back_to_blue"] is False
    # the red team sees it is its turn, without learning an outcome
    ev = [e for e in detail(rt, tid)["events"] if e["kind"] == "back_to_red"]
    assert ev and ev[0]["side"] == "system" and ev[0]["data"] == {}
    # now the red team can mark it not executable, which a result prevented before
    red(rt, tid, 1, status="not_executable")
    assert detail(analyst, tid)["rounds"][0]["state"] == "done"


def test_back_is_refused_for_red_team_auditor_closed_tests_and_older_rounds(
    analyst, auditor, setup
):
    tid, rt = setup["t"]["id"], setup["rt"]
    assert analyst.post(f"/api/tests/{tid}/rounds/1/back", json={"side": "red"}).status_code == 409
    done(analyst, tid)
    assert rt.post(f"/api/tests/{tid}/rounds/1/back", json={"side": "red"}).status_code in (
        401,
        403,
    )
    assert auditor.post(f"/api/tests/{tid}/rounds/1/back", json={"side": "red"}).status_code in (
        401,
        403,
    )
    assert detail(rt, tid)["can_back_to_red"] is False
    analyst.post(f"/api/tests/{tid}/close")
    assert analyst.post(f"/api/tests/{tid}/rounds/1/back", json={"side": "blue"}).status_code == 409
    assert detail(analyst, tid)["can_back_to_blue"] is False
    analyst.post(f"/api/tests/{tid}/reopen")
    analyst.post(f"/api/tests/{tid}/rounds")
    r = analyst.post(f"/api/tests/{tid}/rounds/1/back", json={"side": "blue"})
    assert r.status_code == 409 and "latest round" in r.text
