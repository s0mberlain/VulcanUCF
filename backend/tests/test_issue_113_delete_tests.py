"""#113: tests of a campaign can be deleted; the API says why not when they can't."""

from tests.test_proj3_tests import RULE, campaign, iso, red_user


def _test(client, cid, title="misconfigured"):
    r = client.post(
        f"/api/campaigns/{cid}/tests",
        json={"title": title, "technique": "T1059.001", "links": [{"l3_code": RULE, "scopes": []}]},
    )
    assert r.status_code == 201, r.text
    return r.json()


def _listed(client, cid, tid):
    tests = client.get(f"/api/campaigns/{cid}").json()["test_cases"]
    return next(x for x in tests if x["id"] == tid)


def test_delete_a_test_of_a_running_campaign(admin, make_user):
    analyst = make_user("analyst")
    c = campaign(analyst)
    analyst.post(f"/api/campaigns/{c['id']}/status", json={"status": "running"})
    t = _test(analyst, c["id"])
    keep = _test(analyst, c["id"], "keep")
    assert t["can_delete"] is True and t["delete_blocked"] is None
    # run by red team, no blue outcome yet: still deletable
    r = analyst.put(
        f"/api/tests/{t['id']}/rounds/1/red", json={"exec_status": "executed", "started_at": iso(1)}
    )
    assert r.status_code == 200, r.text
    assert analyst.get(f"/api/tests/{t['id']}").json()["can_delete"] is True
    assert analyst.delete(f"/api/tests/{t['id']}").status_code == 204
    assert analyst.get(f"/api/tests/{t['id']}").status_code == 404
    ids = [x["id"] for x in analyst.get(f"/api/campaigns/{c['id']}").json()["test_cases"]]
    assert ids == [keep["id"]]


def test_reasons_why_a_test_cannot_be_deleted(admin, make_user):
    analyst = make_user("analyst")
    auditor = make_user("auditor")
    c = campaign(analyst)
    analyst.post(f"/api/campaigns/{c['id']}/status", json={"status": "running"})
    t = _test(analyst, c["id"])
    tid = t["id"]
    analyst.put(
        f"/api/tests/{tid}/rounds/1/red", json={"exec_status": "executed", "started_at": iso(1)}
    )
    r = analyst.put(
        f"/api/tests/{tid}/rounds/1/blue", json={"outcome": "alerted", "detected_at": iso(1, 11)}
    )
    assert r.status_code == 200, r.text
    d = analyst.get(f"/api/tests/{tid}").json()
    assert d["can_delete"] is False and d["delete_blocked"] == "has_result"
    assert analyst.delete(f"/api/tests/{tid}").status_code == 409
    # auditors get no reason (they never see the button)
    assert auditor.get(f"/api/tests/{tid}").json()["delete_blocked"] is None

    assert analyst.post(f"/api/tests/{tid}/close").status_code == 200
    assert _listed(analyst, c["id"], tid)["delete_blocked"] == "closed_test"

    assert (
        analyst.post(f"/api/campaigns/{c['id']}/status", json={"status": "closed"}).status_code
        == 200
    )
    assert _listed(analyst, c["id"], tid)["delete_blocked"] == "closed_campaign"
    assert analyst.delete(f"/api/tests/{tid}").status_code == 409


def test_red_team_deletes_only_its_own_unrun_tests_and_gets_no_reason(admin, make_user, app):
    analyst = make_user("analyst")
    rid, rt = red_user(admin, app)
    c = campaign(analyst, "mine", [rid])
    analyst.post(f"/api/campaigns/{c['id']}/status", json={"status": "running"})
    blue = _test(analyst, c["id"], "blue")
    mine = rt.post(
        f"/api/campaigns/{c['id']}/tests", json={"title": "mine", "technique": "T1003"}
    ).json()
    shown = {x["id"]: x for x in rt.get(f"/api/campaigns/{c['id']}").json()["test_cases"]}
    assert shown[blue["id"]]["can_delete"] is False
    assert shown[blue["id"]]["delete_blocked"] is None
    assert shown[mine["id"]]["can_delete"] is True
    assert rt.delete(f"/api/tests/{blue['id']}").status_code == 403
    assert rt.delete(f"/api/tests/{mine['id']}").status_code == 204
