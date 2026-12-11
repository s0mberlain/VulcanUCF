"""Issue #114: tags on campaigns, tests in campaigns, quick tests and library templates."""

# ruff: noqa: F811
from tests.test_proj3_tests import campaign, quick, red_user
from tests.test_proj4_rounds import analyst, auditor, blue, detail, red, scopes, setup  # noqa: F401


def add_test(client, cid, **extra):
    body = {"title": "Encoded PowerShell", "technique": "T1059.001"} | extra
    r = client.post(f"/api/campaigns/{cid}/tests", json=body)
    assert r.status_code == 201, r.text
    return r.json()


def tag(client, tid, tags):
    return client.put(f"/api/tests/{tid}/tags", json={"tags": tags})


def test_tags_are_cleaned_and_reuse_the_spelling_in_use(admin):
    c = campaign(admin)
    a = add_test(admin, c["id"], tags=["  APT29 ", "lateral   movement", "apt29", ""])
    assert a["tags"] == ["APT29", "lateral movement"]
    # another item takes the spelling already in use
    b = add_test(admin, c["id"], title="Other", tags=["apt29", "Lateral Movement", "new"])
    assert b["tags"] == ["APT29", "lateral movement", "new"]
    assert admin.get("/api/test-tags").json() == ["APT29", "lateral movement", "new"]


def test_tag_limits(admin):
    c = campaign(admin)
    r = admin.post(
        f"/api/campaigns/{c['id']}/tests", json={"title": "x", "technique": "", "tags": ["x" * 41]}
    )
    assert r.status_code == 422 and "40" in r.text
    r = admin.post(
        f"/api/campaigns/{c['id']}/tests",
        json={"title": "x", "technique": "", "tags": [f"t{i}" for i in range(21)]},
    )
    assert r.status_code == 422 and "20" in r.text


def test_tags_on_campaigns_and_filter_all_tags(admin):
    a = campaign(admin, name="A")
    r = admin.put(
        f"/api/campaigns/{a['id']}",
        json={
            "name": "A",
            "planned_start": "2026-11-01",
            "planned_end": "2026-12-15",
            "tags": ["Q4", "external"],
        },
    )
    assert r.status_code == 200, r.text and r.json()["tags"] == ["Q4", "external"]
    b = admin.post(
        "/api/campaigns",
        json={
            "name": "B",
            "planned_start": "2026-11-01",
            "planned_end": "2026-12-15",
            "tags": ["q4"],
        },
    ).json()
    assert b["tags"] == ["Q4"]
    names = lambda q: [c["name"] for c in admin.get(f"/api/campaigns{q}").json()]  # noqa: E731
    assert sorted(names("?tag=q4")) == ["A", "B"]
    assert names("?tag=q4&tag=EXTERNAL") == ["A"]
    assert names("?tag=nothing") == []
    # an update without tags keeps them
    r = admin.put(
        f"/api/campaigns/{a['id']}",
        json={"name": "A", "planned_start": "2026-11-01", "planned_end": "2026-12-20"},
    )
    assert r.json()["tags"] == ["Q4", "external"]


def test_quick_tests_and_library_filter(admin, scopes):
    q1 = quick(admin, tags=["lab", "edr"])
    quick(admin, tags=["lab"])
    ids = [t["id"] for t in admin.get("/api/quick-tests?tag=lab&tag=edr").json()]
    assert ids == [q1["id"]]
    assert len(admin.get("/api/quick-tests?tag=LAB").json()) == 2

    admin.post("/api/library", json={"title": "T1", "tags": ["windows"]})
    admin.post("/api/library", json={"title": "T2", "tags": ["linux"]})
    assert [t["title"] for t in admin.get("/api/library?tag=Windows").json()] == ["T1"]
    tpl = admin.get("/api/library?tag=linux").json()[0]
    r = admin.put(f"/api/library/{tpl['id']}", json={"title": "T2", "tags": ["linux", "ssh"]})
    assert r.json()["tags"] == ["linux", "ssh"]


def test_save_to_library_copies_or_takes_the_edited_tags(admin, scopes):
    t = quick(admin, tags=["lab", "edr"])
    assert admin.post(f"/api/tests/{t['id']}/library").json()["tags"] == ["lab", "edr"]
    r = admin.post(f"/api/tests/{t['id']}/library", json={"tags": ["reusable"]})
    assert r.status_code == 201 and r.json()["tags"] == ["reusable"]
    r = admin.post(f"/api/tests/{t['id']}/library", json={"tags": []})
    assert r.json()["tags"] == []
    # the test keeps its own tags
    assert admin.get(f"/api/tests/{t['id']}").json()["tags"] == ["lab", "edr"]


def test_follow_up_copies_campaign_and_test_tags_but_campaign_tags_stay_on_the_campaign(admin):
    c = admin.post(
        "/api/campaigns",
        json={
            "name": "Src",
            "planned_start": "2026-11-01",
            "planned_end": "2026-12-15",
            "tags": ["Q4"],
        },
    ).json()
    t = add_test(admin, c["id"], tags=["edr"])
    assert t["tags"] == ["edr"]  # not inherited from the campaign
    f = admin.post(f"/api/campaigns/{c['id']}/follow-up").json()
    assert f["tags"] == ["Q4"]
    tests = admin.get(f"/api/campaigns/{f['id']}").json()["test_cases"]
    assert [x["tags"] for x in tests] == [["edr"]]


def test_everyone_but_auditors_may_tag_also_when_closed(analyst, auditor, setup):
    tid, red_client = setup["t"]["id"], setup["rt"]
    assert setup["t"]["can_tag"] is True
    # red team: not its own test, still may tag it
    r = tag(red_client, tid, ["red-note"])
    assert r.status_code == 200, r.text
    assert r.json()["tags"] == ["red-note"]
    assert tag(auditor, tid, ["x"]).status_code == 403
    assert auditor.get(f"/api/tests/{tid}").json()["can_tag"] is False

    # a closed test: the definition is locked, tags are still allowed
    red(analyst, tid, 1)
    blue(analyst, tid, 1, "alerted")
    assert analyst.post(f"/api/tests/{tid}/close").status_code == 200
    r = analyst.put(f"/api/tests/{tid}", json={"title": "x", "technique": "", "tags": ["y"]})
    assert r.status_code == 409
    r = tag(analyst, tid, ["needs tuning"])
    assert r.status_code == 200, r.text
    assert r.json()["tags"] == ["needs tuning"]

    # history shows who changed which tags
    ev = [e for e in detail(analyst, tid)["events"] if e["kind"] == "tags"]
    assert [(e["author"], e["data"]) for e in ev] == [
        ("rt1", {"added": ["red-note"], "removed": []}),
        ("analyst1", {"added": ["needs tuning"], "removed": ["red-note"]}),
    ]
    # no change, no entry
    tag(analyst, tid, ["Needs Tuning"])
    assert len([e for e in detail(analyst, tid)["events"] if e["kind"] == "tags"]) == 2


def test_red_team_suggestions_only_from_its_campaigns(admin, analyst, app):
    rid, red = red_user(admin, app)
    mine = campaign(analyst, name="Mine", accounts=[rid])
    other = campaign(analyst, name="Other")
    add_test(analyst, mine["id"], tags=["visible"])
    add_test(analyst, other["id"], tags=["secret"])
    analyst.post("/api/library", json={"title": "tpl", "tags": ["library-only"]})
    assert red.get("/api/test-tags").json() == ["visible"]
    assert analyst.get("/api/test-tags").json() == ["library-only", "secret", "visible"]


def test_test_update_sets_tags_and_keeps_them_when_left_out(admin):
    c = campaign(admin)
    t = add_test(admin, c["id"], tags=["a"])
    r = admin.put(
        f"/api/tests/{t['id']}",
        json={"title": t["title"], "technique": t["technique"], "tags": ["a", "b"]},
    )
    assert r.json()["tags"] == ["a", "b"]
    r = admin.put(f"/api/tests/{t['id']}", json={"title": "New", "technique": t["technique"]})
    assert r.json()["tags"] == ["a", "b"]
