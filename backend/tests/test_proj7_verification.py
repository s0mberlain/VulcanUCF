# ruff: noqa: E501, F811
"""PROJ-7: sources, targets and rule hits per round, campaign summaries, follow-up campaigns.

Test names carry the acceptance criterion (AK-n) of features/PROJ-7-Verification.
"""

from tests.test_proj3_tests import RULE
from tests.test_proj4_rounds import analyst, auditor, blue, detail, red, scopes, setup  # noqa: F401


def hosts(n):
    return [{"label": f"host-{i}", "address": f"10.0.0.{i}"} for i in range(n)]


def test_ak1_sources_and_targets_are_kept_until_changed(analyst, setup):  # AK-1
    tid = setup["t"]["id"]
    d = red(setup["rt"], tid, 1, sources=hosts(2), targets=hosts(1))
    r = d["rounds"][0]
    assert [x["label"] for x in r["sources"]] == ["host-0", "host-1"]
    assert r["targets"] == [{"label": "host-0", "address": "10.0.0.0"}]
    # leaving them out keeps them; an empty list clears them
    r = red(setup["rt"], tid, 1)["rounds"][0]
    assert len(r["sources"]) == 2 and len(r["targets"]) == 1
    assert red(setup["rt"], tid, 1, sources=[])["rounds"][0]["sources"] == []
    # the analyst reads them too
    assert len(detail(analyst, tid)["rounds"][0]["targets"]) == 1


def test_ak1_endpoint_limits(setup):  # AK-1
    tid = setup["t"]["id"]
    body = {"exec_status": "not_run", "sources": hosts(51)}
    assert setup["rt"].put(f"/api/tests/{tid}/rounds/1/red", json=body).status_code == 422
    body = {"exec_status": "not_run", "targets": [{"label": " ", "address": ""}]}
    assert setup["rt"].put(f"/api/tests/{tid}/rounds/1/red", json=body).status_code == 422
    body = {"exec_status": "not_run", "targets": [{"label": "x", "address": "a" * 256}]}
    assert setup["rt"].put(f"/api/tests/{tid}/rounds/1/red", json=body).status_code == 422


def test_ak2_rule_hits_and_visibility(analyst, setup):  # AK-2
    tid, rt = setup["t"]["id"], setup["rt"]
    red(analyst, tid, 1)
    d = blue(analyst, tid, 1, "not_detected", rule_hits={RULE: "no_hit"})
    assert d["rounds"][0]["rule_hits"] == {RULE: "no_hit"}
    # omitted: unchanged
    assert blue(analyst, tid, 1, "not_detected")["rounds"][0]["rule_hits"] == {RULE: "no_hit"}
    # the red team does not see them while the blue side is hidden ...
    assert detail(rt, tid)["rounds"][0]["rule_hits"] == {}
    # ... and does once the campaign is open
    analyst.post(f"/api/campaigns/{setup['c']['id']}/collaboration", json={"collaboration": "open"})
    assert detail(rt, tid)["rounds"][0]["rule_hits"] == {RULE: "no_hit"}


def test_ak2_rule_hits_reject_unknown_rule_and_value(analyst, setup):  # AK-2
    tid = setup["t"]["id"]
    red(analyst, tid, 1)
    url = f"/api/tests/{tid}/rounds/1/blue"
    r = analyst.put(url, json={"outcome": "alerted", "rule_hits": {"NOPE-1": "hit"}})
    assert r.status_code == 422 and "NOPE-1" in r.text
    r = analyst.put(url, json={"outcome": "alerted", "rule_hits": {RULE: "maybe"}})
    assert r.status_code == 422
    # a red team account cannot write the blue part at all
    assert setup["rt"].put(url, json={"outcome": "alerted"}).status_code in (401, 403)


def test_ak3_tactics_progress_and_turns(analyst, setup):  # AK-3
    c, t, rt = setup["c"], setup["t"], setup["rt"]
    assert detail(analyst, t["id"])["tactics"] == ["execution"]
    second = analyst.post(
        f"/api/campaigns/{c['id']}/tests", json={"title": "Second", "technique": "T1078"}
    ).json()
    row = next(x for x in analyst.get("/api/campaigns").json() if x["id"] == c["id"])
    assert row["progress"] == 0 and row["turns"] == {"red": 2, "blue": 0, "ready": 0}
    red(analyst, t["id"], 1)
    row = analyst.get(f"/api/campaigns/{c['id']}").json()
    assert row["turns"] == {"red": 1, "blue": 1, "ready": 0}
    blue(analyst, t["id"], 1, "alerted")
    row = analyst.get(f"/api/campaigns/{c['id']}").json()
    # PROJ-8: progress counts closed tests; a finished one is ready to close
    assert row["progress"] == 0 and row["turns"] == {"red": 1, "blue": 0, "ready": 1}
    analyst.post(f"/api/tests/{t['id']}/close")
    row = analyst.get(f"/api/campaigns/{c['id']}").json()
    assert row["progress"] == 1 and row["turns"] == {"red": 1, "blue": 0, "ready": 0}
    assert row["updated_at"]
    assert second["tactics"]
    # a closed test counts for the red team too, even while the blue side is hidden
    row = next(x for x in rt.get("/api/campaigns").json() if x["id"] == c["id"])
    assert row["progress"] == 1 and row["turns"] == {"red": 1, "blue": 0, "ready": 0}


def test_ak4_follow_up_copies_tests_without_results(analyst, setup, auditor):  # AK-4
    c, t = setup["c"], setup["t"]
    red(analyst, t["id"], 1)
    blue(analyst, t["id"], 1, "alerted")
    r = analyst.post(f"/api/campaigns/{c['id']}/follow-up")
    assert r.status_code == 201, r.text
    f = r.json()
    assert f["status"] == "planned" and f["name"] == f"{c['name']} – follow-up"
    assert f["follow_up_of"] == {"id": c["id"], "name": c["name"]}
    assert [a["id"] for a in f["accounts"]] == [setup["rid"]]
    d = analyst.get(f"/api/campaigns/{f['id']}").json()
    assert d["tests"] == 1 and d["progress"] == 0 and d["outcomes"]["alerted"] == 0
    copy = d["test_cases"][0]
    assert copy["title"] == t["title"] and copy["outcome"] is None and copy["round_count"] == 1
    assert [(x["l3_code"], x["scopes"]) for x in copy["links"]] == [(RULE, ["Windows", "Linux"])]
    # the original is untouched, a second copy gets its own name
    assert analyst.get(f"/api/campaigns/{c['id']}").json()["turns"]["ready"] == 1
    assert (
        analyst.post(f"/api/campaigns/{c['id']}/follow-up").json()["name"].endswith("follow-up 2")
    )
    # the red team and the auditor may not copy
    assert setup["rt"].post(f"/api/campaigns/{c['id']}/follow-up").status_code in (401, 403)
    assert auditor.post(f"/api/campaigns/{c['id']}/follow-up").status_code in (401, 403)
    assert analyst.post("/api/campaigns/9999/follow-up").status_code == 404


def test_ak5_defaults_for_rounds_without_the_new_fields(analyst, setup):  # AK-5
    r = detail(analyst, setup["t"]["id"])["rounds"][0]
    assert r["sources"] == [] and r["targets"] == [] and r["rule_hits"] == {}


def test_ak8_campaign_activity_feed_and_visibility(analyst, setup):  # AK-8
    c, tid, rt = setup["c"], setup["t"]["id"], setup["rt"]
    red(analyst, tid, 1)
    blue(analyst, tid, 1, "alerted")
    analyst.post(f"/api/tests/{tid}/comments", json={"text": "hello"})
    feed = analyst.get(f"/api/campaigns/{c['id']}/activity").json()
    kinds = [e["kind"] for e in feed]
    assert "result" in kinds and "comment" in kinds and "campaign_status" not in kinds
    assert all(e["test_title"] == "PowerShell" and e["test_id"] == tid for e in feed)
    assert feed == sorted(feed, key=lambda e: (e["at"], e["id"]), reverse=True)
    # a red team account does not see the blue side's entries while they are hidden
    seen = rt.get(f"/api/campaigns/{c['id']}/activity").json()
    assert "result" not in [e["kind"] for e in seen]
    assert analyst.get("/api/campaigns/9999/activity").status_code == 404


def test_ak10_saving_only_hosts_records_no_execution_event(analyst, setup):  # AK-10
    tid = setup["t"]["id"]
    red(setup["rt"], tid, 1, status="not_run", sources=hosts(1))
    events = detail(analyst, tid)["events"]
    assert "execution" not in [e["kind"] for e in events]
    assert detail(analyst, tid)["rounds"][0]["sources"][0]["label"] == "host-0"


def test_ak11_hidden_blue_side_stays_hidden_in_the_new_fields(analyst, setup):  # AK-11
    c, tid, rt = setup["c"], setup["t"]["id"], setup["rt"]
    red(analyst, tid, 1, sources=hosts(1))
    blue(analyst, tid, 1, "not_detected", rule_hits={RULE: "no_hit"})
    d = rt.get(f"/api/campaigns/{c['id']}").json()
    assert d["outcomes"] is None
    assert d["test_cases"][0]["outcome"] is None and d["test_cases"][0]["links"] == []
    assert d["test_cases"][0]["status"] == "waiting" and d["progress"] == 0
    r = detail(rt, tid)["rounds"][0]
    assert r["outcome"] is None and r["rule_hits"] == {} and r["blue_notes"] is None
    assert len(r["sources"]) == 1  # the red side's own data stays visible
    # closed: everything is visible
    analyst.post(f"/api/campaigns/{c['id']}/status", json={"status": "closed"})
    assert detail(rt, tid)["rounds"][0]["rule_hits"] == {RULE: "no_hit"}
    assert rt.get(f"/api/campaigns/{c['id']}").json()["progress"] == 1
