"""Issue #102: tests and test templates may have no ATT&CK technique ("" stands for none)."""

from tests.test_proj3_tests import RULE, campaign, iso, quick


def no_tech_quick(client, title="Manual check", outcome="not_detected", days_ago=1, **extra):
    body = {
        "title": title,
        "exec_status": "executed",
        "executed_at": iso(days_ago),
        "outcome": outcome,
    } | extra
    r = client.post("/api/quick-tests", json=body)
    assert r.status_code == 201, r.text
    return r.json()


def test_quick_test_campaign_test_and_template_without_technique(admin):
    t = no_tech_quick(admin, outcome="alerted", detected_at=iso(1, 11))
    assert t["technique"] == "" and t["technique_name"] is None and t["tactics"] == []

    c = campaign(admin)
    r = admin.post(
        f"/api/campaigns/{c['id']}/tests", json={"title": "No technique", "technique": ""}
    )
    assert r.status_code == 201, r.text
    assert r.json()["technique"] == ""
    assert admin.get(f"/api/tests/{r.json()['id']}").status_code == 200

    r = admin.post("/api/library", json={"title": "Template without technique"})
    assert r.status_code == 201, r.text
    assert r.json()["technique"] == "" and r.json()["technique_name"] is None
    tpl = admin.post(f"/api/tests/{t['id']}/library").json()
    assert tpl["technique"] == ""


def test_technique_is_still_checked(admin):
    c = campaign(admin)
    bad = admin.post(f"/api/campaigns/{c['id']}/tests", json={"title": "x", "technique": "T10"})
    assert bad.status_code == 422
    ok = admin.post(f"/api/campaigns/{c['id']}/tests", json={"title": "x", "technique": " T1003 "})
    assert ok.status_code == 201, ok.text
    assert ok.json()["technique"] == "T1003"


def test_each_failed_test_without_technique_and_rule_is_its_own_gap(admin, make_user):
    a = no_tech_quick(admin, title="A", days_ago=2)
    b = no_tech_quick(admin, title="B", days_ago=1)
    gaps = admin.get("/api/test-gaps").json()
    assert sorted(g["test_id"] for g in gaps if g["technique"] == "") == sorted([a["id"], b["id"]])
    # a later success of another technique-less test settles neither of them
    no_tech_quick(admin, title="C", outcome="alerted", detected_at=iso(0, 11), days_ago=0)
    assert admin.get("/api/test-gaps/count").json() == {"open": 2}

    from tests.test_proj11_exceptions import accept_finding

    accept_finding(
        admin, make_user("admin", "boss"), next(g for g in gaps if g["test_id"] == a["id"])
    )
    open_ = [g["test_id"] for g in admin.get("/api/test-gaps").json()]
    assert open_ == [b["id"]]
    assert admin.get(f"/api/tests/{b['id']}").json()["open_gaps"] == 1
    assert admin.get(f"/api/tests/{a['id']}").json()["open_gaps"] == 0


def test_rule_linked_test_without_technique_verifies_the_rule(admin):
    t = quick(admin, technique="", scopes=(), outcome="alerted")
    assert t["technique"] == ""
    st = admin.get(f"/api/l3/{RULE}/tests").json()
    assert st["state"] == "verified", st
