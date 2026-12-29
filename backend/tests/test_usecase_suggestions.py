"""ATT&CK data components on log sources, use case suggestions, DeTT&CT import, ATT&CK data
setting (app/datacomponents.py, app/attack_store.py)."""

import gzip
import json
from datetime import UTC, date, datetime, timedelta

import pytest

from app import attack, attack_store
from app import datacomponents as dcm
from app.attack_data.update import build

KERBEROAST = "T1558.003"


@pytest.fixture
def analyst(make_user):
    return make_user("analyst")


@pytest.fixture
def auditor(make_user):
    return make_user("auditor")


@pytest.fixture(autouse=True)
def _bundled():
    """Each test starts from the bundled ATT&CK data."""
    attack.use(None)
    attack_store._loaded_stamp = None
    yield
    attack.use(None)
    attack_store._loaded_stamp = None


def source(client, name="Windows Security DC"):
    r = client.post("/api/references/log_source", json={"name": name})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def dc(name: str) -> str:
    return dcm.by_name()[name.lower()]


def put(client, sid, rows, preset=None):
    return client.put(
        f"/api/log-sources/{sid}/data-components", json={"preset": preset, "components": rows}
    )


def tech(client, tid, **params):
    r = client.get("/api/attack/suggestions", params=params)
    assert r.status_code == 200, r.text
    return next((t for t in r.json()["techniques"] if t["id"] == tid), None)


# ------------------------------------------------------------------ data and presets


def test_bundled_data_has_components_per_technique():
    d = attack.bundled()
    assert len(d["data_components"]) > 80
    lsass = d["techniques"]["T1003.001"]
    assert "Windows" in lsass["platforms"]
    assert dc("Process Access") in lsass["dc"]["Windows"]
    # every component a technique names is in the catalogue
    known = set(d["data_components"])
    assert all(x in known for t in d["techniques"].values() for v in t["dc"].values() for x in v)


def test_presets_use_known_component_names():
    names = dcm.by_name()
    for key, p in dcm.PRESETS.items():
        for n in p["full"] + p["partial"]:
            assert n.lower() in names, f"{key}: {n}"
        assert not set(p["full"]) & set(p["partial"]), key
        assert set(p["platforms"]) <= set(dcm.platform_list()), key


def test_preset_levels_cached_and_follow_data_in_use():
    """The levels of a preset are built once per ATT&CK data in use, and again after a switch."""
    key = next(iter(dcm.PRESETS))
    first = dcm.preset_levels(key)
    assert first
    assert dcm.preset_levels(key) == first
    first.clear()  # callers get their own copy
    assert dcm.preset_levels(key)
    assert dcm.preset_levels("no-such-preset") == {}

    # Other data: rename every data component, so no preset name matches any more.
    other = json.loads(json.dumps(attack.bundled()))
    for v in other["data_components"].values():
        v["name"] = "renamed " + v["name"]
    attack.use(other)
    assert dcm.preset_levels(key) == {}
    attack.use(None)
    assert dcm.preset_levels(key)


def test_build_reads_detection_strategies_and_old_detects():
    """v18+: strategy -> analytics (per platform) -> log source references; older: detects."""
    ident = {
        "type": "x-mitre-matrix",
        "id": "m",
        "modified": "2030-01-01T00:00:00Z",
        "tactic_refs": ["ta"],
    }
    objs = [
        ident,
        {
            "type": "x-mitre-tactic",
            "id": "ta",
            "name": "Execution",
            "x_mitre_shortname": "execution",
            "external_references": [{"source_name": "mitre-attack", "external_id": "TA0002"}],
        },
        {
            "type": "attack-pattern",
            "id": "ap1",
            "name": "New",
            "x_mitre_platforms": ["Linux"],
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
            "external_references": [{"source_name": "mitre-attack", "external_id": "T9001"}],
        },
        {
            "type": "attack-pattern",
            "id": "ap2",
            "name": "Old",
            "x_mitre_platforms": ["Windows"],
            "kill_chain_phases": [],
            "external_references": [{"source_name": "mitre-attack", "external_id": "T9002"}],
        },
        {
            "type": "x-mitre-data-component",
            "id": "dc1",
            "name": "Process Creation",
            "description": "Birth of a process. (Citation: X) Examples:",
            "external_references": [{"source_name": "mitre-attack", "external_id": "DC0032"}],
        },
        {"type": "x-mitre-detection-strategy", "id": "ds1", "x_mitre_analytic_refs": ["an1"]},
        {
            "type": "x-mitre-analytic",
            "id": "an1",
            "x_mitre_platforms": ["Linux"],
            "x_mitre_log_source_references": [{"x_mitre_data_component_ref": "dc1", "name": "a"}],
        },
        {
            "type": "relationship",
            "id": "r1",
            "relationship_type": "detects",
            "source_ref": "ds1",
            "target_ref": "ap1",
        },
        {
            "type": "relationship",
            "id": "r2",
            "relationship_type": "detects",
            "source_ref": "dc1",
            "target_ref": "ap2",
        },
    ]
    d = build({"objects": objs})
    assert d["techniques"]["T9001"]["dc"] == {"Linux": ["DC0032"]}
    assert d["techniques"]["T9002"]["dc"] == {"*": ["DC0032"]}
    assert d["data_components"]["DC0032"] == {
        "name": "Process Creation",
        "description": "Birth of a process.",
        "group": "Process",
    }


def test_catalogue_and_presets_api(auditor):
    cat = auditor.get("/api/attack/data-components").json()
    assert cat["version"] == attack.bundled()["version"]
    groups = {g["name"]: [c["name"] for c in g["components"]] for g in cat["groups"]}
    assert "Process Creation" in groups["Process"]
    presets = {p["key"]: p for p in auditor.get("/api/attack/data-components/presets").json()}
    assert presets["sysmon"]["levels"][dc("Process Access")] == "full"


# ------------------------------------------------------------------ mapping of a log source


def test_mapping_save_audit_and_status(analyst, admin, auditor):
    sid = source(analyst)
    rows = [
        {"component": dc("Active Directory Credential Request"), "level": "full"},
        {
            "component": dc("Process Creation"),
            "level": "partial",
            "note": "servers only",
            "origin": "preset",
        },
    ]
    r = put(analyst, sid, rows, preset="winsec")
    assert r.status_code == 200, r.text
    got = r.json()
    assert got["preset"] == "winsec"
    assert {c["component"]: c["level"] for c in got["components"]} == {
        dc("Active Directory Credential Request"): "full",
        dc("Process Creation"): "partial",
    }
    st = next(x for x in analyst.get("/api/log-sources/verification").json() if x["id"] == sid)
    assert (st["dc_full"], st["dc_partial"], st["dc_preset"]) == (1, 1, "winsec")

    # change one, drop one: audit shows old -> new per component
    r = put(analyst, sid, [{"component": dc("Process Creation"), "level": "full"}])
    assert r.status_code == 200
    log = admin.get("/api/audit").json()
    entry = next(e for e in log if e["entity"] == "log_source" and e["action"] == "update")
    changes = entry["changes"]["data_components"]
    assert changes["Process Creation"] == ["partial (servers only)", "full"]
    assert changes["Active Directory Credential Request"] == ["full", "none"]

    # readers cannot edit; unknown components and presets are refused
    assert put(auditor, sid, []).status_code == 403
    assert put(analyst, sid, [{"component": "DC9999", "level": "full"}]).status_code == 422
    assert put(analyst, sid, [], preset="nope").status_code == 422
    assert auditor.get(f"/api/log-sources/{sid}/data-components").status_code == 200
    assert analyst.get("/api/log-sources/999999/data-components").status_code == 404


# ------------------------------------------------------------------ suggestions


def test_suggestion_coverage_partial_counts_half(analyst):
    sid = source(analyst)
    t = tech(analyst, KERBEROAST, platform="Windows")
    assert t["points"] == 0 and t["state"] == "suggest"
    needed = [c["id"] for c in t["components"]]
    put(analyst, sid, [{"component": needed[0], "level": "partial"}])
    t = tech(analyst, KERBEROAST, platform="Windows")
    assert t["partial"] == 1 and t["points"] == 0.5
    assert t["coverage"] == round(0.5 / t["total"], 4)
    assert t["components"][0]["sources"][0]["name"] == "Windows Security DC"
    # only another log source counted: nothing
    other = source(analyst, "Firewall DC")
    assert tech(analyst, KERBEROAST, platform="Windows", log_source=other)["points"] == 0
    # platform filter: Kerberoasting is not a Linux technique
    assert tech(analyst, KERBEROAST, platform="Linux") is None


def test_rule_marks_technique_covered_and_maps_l2(analyst):
    sid = source(analyst)
    t = tech(analyst, KERBEROAST, platform="Windows")
    put(analyst, sid, [{"component": c["id"], "level": "full"} for c in t["components"]])
    t = tech(analyst, KERBEROAST, platform="Windows")
    assert t["coverage"] == 1 and t["state"] == "suggest"
    assert t["l2"] is None or t["l2"]["code"]  # mapped only when a rule uses it
    r = analyst.post(
        "/api/l3",
        json={
            "code": "AO-CRE-90",
            "name": "Kerberoasting",
            "attack_techniques": [KERBEROAST],
            "log_sources": ["Windows Security DC"],
        },
    )
    assert r.status_code == 201, r.text
    t = tech(analyst, KERBEROAST, platform="Windows")
    assert t["state"] == "covered"
    assert t["l2"]["code"] == "AO-CRE"
    assert [x["code"] for x in t["rules"]] == ["AO-CRE-90"]
    # a sibling sub-technique maps to the same L2 through the parent technique
    sib = tech(analyst, "T1558.001", platform="Windows")
    assert sib is None or sib["l2"]["code"] == "AO-CRE"


def test_failed_test_makes_detection_unproven(analyst):
    sid = source(analyst)
    t = tech(analyst, KERBEROAST, platform="Windows")
    put(analyst, sid, [{"component": c["id"], "level": "full"} for c in t["components"]])
    analyst.post(
        "/api/l3", json={"code": "AO-CRE-91", "name": "K", "attack_techniques": [KERBEROAST]}
    )
    when = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    r = analyst.post(
        "/api/quick-tests",
        json={
            "title": "Rubeus kerberoast",
            "technique": KERBEROAST,
            "links": [{"l3_code": "AO-CRE-91", "scopes": []}],
            "exec_status": "executed",
            "executed_at": when,
            "outcome": "not_detected",
        },
    )
    assert r.status_code == 201, r.text
    t = tech(analyst, KERBEROAST, platform="Windows")
    assert t["state"] == "unproven"
    assert t["failed_rule"]["code"] == "AO-CRE-91"
    assert t["failed_rule"]["failed"]["outcome"] == "not_detected"


def test_unlock_options_from_presets(analyst):
    sid = source(analyst, "Domain controllers")
    put(analyst, sid, [], preset="winsec")
    t = tech(analyst, KERBEROAST, platform="Windows")
    adcr = dc("Active Directory Credential Request")
    opts = next(u["options"] for u in t["unlock"] if u["component"] == adcr)
    assert opts[0] == {
        "kind": "raise",
        "log_source_id": sid,
        "label": "Domain controllers",
        "preset": "winsec",
        "from_level": "none",
        "level": "full",
    }
    # presets no log source uses yet are offered as new log sources
    lsass = tech(analyst, "T1003.001", platform="Windows")
    kinds = {o["preset"] for u in lsass["unlock"] for o in u["options"] if o["kind"] == "new"}
    assert "sysmon" in kinds or "edr" in kinds


# ------------------------------------------------------------------ DeTT&CT


DETTECT = b"""
version: 1.2
file_type: data-source-administration
name: soc
platform: [Windows]
data_sources:
  - data_source_name: Active Directory Credential Request
    data_source:
      - applicable_to: [domain controllers]
        products: [Windows event log]
        available_for_data_analytics: true
        comment: 4768/4769
        data_quality: {device_completeness: 5, data_field_completeness: 4, timeliness: 5,
                       consistency: 4, retention: 4}
  - data_source_name: Process Creation
    data_source:
      - applicable_to: [all]
        products: [Windows event log, Zeek]
        data_quality: {device_completeness: 2, data_field_completeness: 2, timeliness: 1,
                       consistency: 1, retention: 2}
  - data_source_name: Process monitoring
    data_source:
      - products: [Old]
"""


def test_dettect_preview_plan_apply(analyst, admin):
    sid = source(analyst, "Windows event log")
    put(analyst, sid, [{"component": dc("Process Creation"), "level": "full", "note": "mine"}])
    r = analyst.post(
        "/api/log-sources/dettect/preview",
        files={"file": ("soc.yaml", DETTECT, "application/x-yaml")},
    )
    assert r.status_code == 200, r.text
    p = r.json()
    assert p["unknown"] == ["Process monitoring"]
    products = {x["product"]: x["log_source_id"] for x in p["products"]}
    assert products == {"Windows event log": sid, "Zeek": None}
    lvl = {(e["product"], e["component_name"]): e["level"] for e in p["entries"]}
    assert lvl[("Windows event log", "Active Directory Credential Request")] == "full"
    assert lvl[("Windows event log", "Process Creation")] == "partial"

    body = {"entries": p["entries"], "assign": products}
    plan = analyst.post("/api/log-sources/dettect/plan", json=body).json()
    assert len(plan["new"]) == 1 and len(plan["conflicts"]) == 1 and plan["skipped"] == 1
    key = plan["conflicts"][0]["key"]
    assert plan["conflicts"][0]["mine"]["level"] == "full"

    # nothing written yet
    got = analyst.get(f"/api/log-sources/{sid}/data-components").json()["components"]
    assert len(got) == 1

    # keep the higher level: mine (full) stays
    r = analyst.post(
        "/api/log-sources/dettect/apply",
        json=body | {"file": "soc.yaml", "choices": {key: "higher"}},
    )
    assert r.status_code == 200, r.text
    assert r.json()["written"] == 1 and r.json()["identical_skipped"] == 0
    got = {
        c["component"]: c
        for c in analyst.get(f"/api/log-sources/{sid}/data-components").json()["components"]
    }
    assert got[dc("Process Creation")]["level"] == "full"
    assert got[dc("Active Directory Credential Request")]["origin"] == "dettect"
    assert "DeTT&CT quality 4.4" in got[dc("Active Directory Credential Request")]["note"]
    entry = next(e for e in admin.get("/api/audit").json() if e["entity"] == "dettect")
    assert entry["changes"]["added"] == 1 and entry["entity_key"] == "soc.yaml"

    # take imported
    r = analyst.post("/api/log-sources/dettect/plan", json=body).json()
    assert len(r["identical"]) == 1 and len(r["conflicts"]) == 1
    analyst.post("/api/log-sources/dettect/apply", json=body | {"choices": {key: "theirs"}})
    got = analyst.get(f"/api/log-sources/{sid}/data-components").json()["components"]
    assert {c["component"]: c["level"] for c in got}[dc("Process Creation")] == "partial"


def test_dettect_rejects_other_files(analyst):
    for raw, msg in (
        (b"a: [", "Not a valid YAML"),
        (b"file_type: technique-administration\ndata_sources: []", "technique-administration"),
        (b"foo: 1", "no data_sources"),
    ):
        r = analyst.post("/api/log-sources/dettect/preview", files={"file": ("x.yaml", raw)})
        assert r.status_code == 422 and msg in r.text, r.text


# ------------------------------------------------------------------ ATT&CK data setting


def test_attack_mode_and_import(admin, analyst):
    info = admin.get("/api/settings/attack").json()
    assert info["mode"] == "offline" and info["source"] == "bundled"
    assert analyst.put("/api/settings/attack", json={"mode": "online"}).status_code == 403
    r = admin.put("/api/settings/attack", json={"mode": "online"})
    assert r.status_code == 200 and r.json()["mode"] == "online"

    newer = dict(attack.bundled(), version="2099-01-01")
    raw = gzip.compress(json.dumps(newer).encode())
    r = admin.post("/api/settings/attack/import", files={"file": ("attack.json.gz", raw)})
    assert r.status_code == 200, r.text
    assert r.json()["version"] == "2099-01-01" and r.json()["source"] == "import"
    assert analyst.get("/api/attack/coverage").json()["version"] == "2099-01-01"

    # another replica (or a restart) picks the stored data up
    attack.use(None)
    attack_store._loaded_stamp = None
    assert analyst.get("/api/settings/attack").json()["version"] == "2099-01-01"

    bad = admin.post("/api/settings/attack/import", files={"file": ("x.json", b"{}")})
    assert bad.status_code == 422
    old = admin.post(
        "/api/settings/attack/import",
        files={
            "file": (
                "x.json",
                json.dumps({"tactics": [], "techniques": {"T1": {}}, "version": "1"}),
            )
        },
    )
    assert old.status_code == 422 and "data components" in old.text


# ------------------------------------------------------------------ snoozed suggestions (#96)


def snooze(client, tid, until=None, reason="Not used here"):
    return client.put(
        f"/api/attack/suggestions/{tid}/snooze",
        json={"until": (until or date.today() + timedelta(days=30)).isoformat(), "reason": reason},
    )


def test_snooze_until_date_and_wake(analyst, admin):
    later = date.today() + timedelta(days=30)
    r = snooze(analyst, KERBEROAST, later, "Next quarter")
    assert r.status_code == 200, r.text
    assert r.json()["until"] == later.isoformat() and r.json()["by"] == "analyst1"
    s = tech(analyst, KERBEROAST)["snooze"]
    assert s["until"] == later.isoformat() and s["reason"] == "Next quarter"
    # other techniques are not affected, a sub-technique's parent neither
    assert tech(analyst, "T1558")["snooze"] is None
    # snoozing again replaces the first one
    even_later = date.today() + timedelta(days=60)
    assert snooze(analyst, KERBEROAST, even_later, "No AD").status_code == 200
    assert tech(analyst, KERBEROAST)["snooze"]["until"] == even_later.isoformat()
    assert analyst.delete(f"/api/attack/suggestions/{KERBEROAST}/snooze").status_code == 204
    assert tech(analyst, KERBEROAST)["snooze"] is None
    assert analyst.delete(f"/api/attack/suggestions/{KERBEROAST}/snooze").status_code == 404
    log = admin.get("/api/audit", params={"entity": "suggestion"}).json()
    assert [a["action"] for a in log][:3] == ["unsnooze", "snooze", "snooze"]


def test_expired_snooze_comes_back(app, analyst):
    from app.models import SuggestionSnooze

    with app.state.sessionmaker() as db:
        db.add(
            SuggestionSnooze(technique=KERBEROAST, until=date.today(), reason="old", created_by="x")
        )
        db.commit()
        assert dcm.snoozes(db, date.today() - timedelta(days=1))[KERBEROAST]["reason"] == "old"
    assert tech(analyst, KERBEROAST)["snooze"] is None


def test_snooze_validation_and_roles(analyst, auditor):
    assert snooze(auditor, KERBEROAST).status_code == 403
    assert snooze(analyst, "T9999").status_code == 404
    assert snooze(analyst, "not-an-id").status_code == 422
    assert snooze(analyst, KERBEROAST, date.today()).status_code == 422
    assert snooze(analyst, KERBEROAST, reason="   ").status_code == 422
    # not applicable is an exception since PROJ-11
    r = analyst.put(f"/api/attack/suggestions/{KERBEROAST}/snooze", json={"reason": "x"})
    assert r.status_code == 422
    assert auditor.delete(f"/api/attack/suggestions/{KERBEROAST}/snooze").status_code == 403


def test_snooze_needs_technique_without_rule(analyst):
    r = analyst.post(
        "/api/l3", json={"code": "AO-CRE-92", "name": "K", "attack_techniques": [KERBEROAST]}
    )
    assert r.status_code == 201, r.text
    assert snooze(analyst, KERBEROAST).status_code == 409


def test_snooze_on_revoked_id_follows_replacement_and_is_exported(app, analyst, admin):
    from app.models import SuggestionSnooze

    open_ids = {
        t["id"]
        for t in analyst.get("/api/attack/suggestions").json()["techniques"]
        if not t["rules"]
    }
    old, new = next((k, v) for k, v in attack.data()["revoked"].items() if v in open_ids)
    with app.state.sessionmaker() as db:
        until = date.today() + timedelta(days=30)
        db.add(SuggestionSnooze(technique=old, until=until, reason="legacy", created_by="x"))
        db.commit()
    s = tech(analyst, new)["snooze"]
    assert s["reason"] == "legacy" and s["technique"] == old
    exported = admin.get("/api/export/json").json()["suggestion_snoozes"]
    assert exported[0]["technique"] == old and exported[0]["until"] == until.isoformat()
