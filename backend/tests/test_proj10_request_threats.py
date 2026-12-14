"""PROJ-10 (#147): a detection request can cover several threats.

Test names carry the acceptance criterion (AK-n) or edge case (EC-n) of features/PROJ-10.
"""

from app import interviews as ivmod

WEB_SPOOF = {"component": "web", "category": "spoofing"}


def test_ak17_draft_request_with_one_threat_becomes_a_list():
    old = [{"key": "k1", "title": "Bulk export", "description": "", "threat": WEB_SPOOF}]
    (up,) = ivmod.upgrade_requests(old)
    assert up["threats"] == [WEB_SPOOF]
    assert "threat" not in up
    assert up["key"] == "k1"


def test_ak17_frozen_request_with_one_threat_becomes_a_list():
    old = [
        {
            "key": "k1",
            "title": "Bulk export",
            "description": "",
            "component": "web",
            "component_name": "Web front end",
            "category": "spoofing",
        }
    ]
    (up,) = ivmod.upgrade_requests(old)
    assert up["threats"] == [
        {"component": "web", "component_name": "Web front end", "category": "spoofing"}
    ]
    assert not {"component", "component_name", "category"} & up.keys()


def test_ak17_keys_of_requests_without_one_stay_the_same():
    # a request written before PROJ-1 has no key; it is derived from its threat and text, and
    # must come out as before, or status, note and link of the request would be lost
    old_draft = [{"key": "", "text": "Same", "threat": WEB_SPOOF}]
    old_result = [{"key": "", "text": "Same", "component": "web", "category": "spoofing"}]
    expected = ivmod.request_key(("web", "spoofing"), "Same", set())
    assert ivmod.upgrade_requests(old_draft)[0]["key"] == expected
    assert ivmod.upgrade_requests(old_result)[0]["key"] == expected


# ---------------------------------------------------------------- S1: saving a draft

import pytest  # noqa: E402

from tests.test_interviews import component, new_system, save, start, threat  # noqa: E402

API_SPOOF = {"component": "api", "category": "spoofing"}
WEB_TAMPER = {"component": "web", "category": "tampering"}


@pytest.fixture
def analyst(make_user):
    return make_user("analyst")


def two_components(analyst):
    s = new_system(analyst)
    iv = save(
        analyst,
        start(analyst, s["id"]),
        components=[
            component(threats=[threat("spoofing"), threat("tampering")]),
            component(key="api", name="Payments API", threats=[threat("spoofing")]),
        ],
    )
    return s, iv


def req(threats, key="r1", title="Credential stuffing"):
    return {"key": key, "title": title, "description": "", "threats": threats}


def test_ak2_request_with_threats_of_two_components(analyst):
    _, iv = two_components(analyst)
    out = save(analyst, iv, requests=[req([WEB_SPOOF, API_SPOOF])])
    (r,) = out["view"]["requests"]
    assert r["threats"] == [
        {"component": "web", "component_name": "Web front end", "category": "spoofing"},
        {"component": "api", "component_name": "Payments API", "category": "spoofing"},
    ]


def test_ec1_two_threats_of_the_same_component(analyst):
    _, iv = two_components(analyst)
    out = save(analyst, iv, requests=[req([WEB_SPOOF, WEB_TAMPER])])
    assert [x["category"] for x in out["view"]["requests"][0]["threats"]] == [
        "spoofing",
        "tampering",
    ]


def test_ak3_request_without_threat_is_refused(analyst):
    _, iv = two_components(analyst)
    save(analyst, iv, expect=422, requests=[req([])])


def test_ak4_threat_that_does_not_apply_is_refused(analyst):
    _, iv = two_components(analyst)
    save(
        analyst,
        iv,
        expect=422,
        requests=[req([WEB_SPOOF, {"component": "api", "category": "tampering"}])],
    )


def test_ak4_a_threat_listed_twice_counts_once(analyst):
    _, iv = two_components(analyst)
    out = save(analyst, iv, requests=[req([WEB_SPOOF, API_SPOOF, WEB_SPOOF])])
    assert len(out["view"]["requests"][0]["threats"]) == 2


def test_api_still_takes_a_single_threat(analyst):
    # README "API": a client written before PROJ-10 sends `threat`
    _, iv = two_components(analyst)
    old = {"key": "r1", "title": "Bulk export", "description": "", "threat": API_SPOOF}
    out = save(analyst, iv, requests=[old])
    assert [x["component"] for x in out["view"]["requests"][0]["threats"]] == ["api"]


# ---------------------------------------------------------------- S2, S3, S5: after completion

from tests.test_interviews import complete  # noqa: E402


def completed_with(analyst, requests, api_likelihood=3, api_impact=4):
    s = new_system(analyst)
    iv = save(
        analyst,
        start(analyst, s["id"]),
        components=[
            component(threats=[threat("spoofing"), threat("tampering")]),
            component(
                key="api",
                name="Payments API",
                threats=[threat("spoofing", likelihood=api_likelihood, impact=api_impact)],
            ),
        ],
        requests=requests,
    )
    return s, complete(analyst, iv)


def test_ak8_system_page_lists_all_threats_of_a_request(analyst):
    s, _ = completed_with(analyst, [req([WEB_SPOOF, API_SPOOF])])
    d = analyst.get(f"/api/systems/{s['id']}").json()
    (g,) = d["gap_requests"]
    assert [(x["component_name"], x["category"]) for x in g["threats"]] == [
        ("Web front end", "spoofing"),
        ("Payments API", "spoofing"),
    ]


def test_ak10_ak11_request_under_each_threat_but_counted_once(analyst):
    s, _ = completed_with(analyst, [req([WEB_SPOOF, API_SPOOF])])
    d = analyst.get(f"/api/systems/{s['id']}").json()
    rows = {(r["component"], r["category"]): r for r in d["risks"]}
    assert [q["key"] for q in rows[("web", "spoofing")]["requests"]] == ["r1"]
    assert [q["key"] for q in rows[("api", "spoofing")]["requests"]] == ["r1"]
    assert rows[("web", "tampering")]["requests"] == []
    blind = sum(g["blind"] for g in d["gap_log_sources"])
    assert d["gaps"] == 1 + len(d["gap_risks"]) + len(d["gap_no_rules"]) + blind


def test_ak17_frozen_interview_keeps_all_threats(analyst):
    _, done = completed_with(analyst, [req([WEB_SPOOF, API_SPOOF])])
    got = analyst.get(f"/api/interviews/{done['id']}").json()
    assert [x["component"] for x in got["view"]["requests"][0]["threats"]] == ["web", "api"]


def overview(client) -> list[dict]:
    r = client.get("/api/detection-requests")
    assert r.status_code == 200, r.text
    return r.json()["requests"]


def test_ak8_ak12_overview_lists_threats_with_the_highest_risk_score(analyst):
    # web spoofing 3 x 4 = 12, api spoofing 5 x 5 = 25
    completed_with(analyst, [req([WEB_SPOOF, API_SPOOF])], api_likelihood=5, api_impact=5)
    (row,) = overview(analyst)
    assert [(x["component_name"], x["category"]) for x in row["threats"]] == [
        ("Web front end", "spoofing"),
        ("Payments API", "spoofing"),
    ]
    assert row["risk_score"] == 25


def test_ak9_report_with_several_threats(analyst):
    _, done = completed_with(analyst, [req([WEB_SPOOF, API_SPOOF])])
    r = analyst.get(f"/api/interviews/{done['id']}/pdf?lang=de")
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
