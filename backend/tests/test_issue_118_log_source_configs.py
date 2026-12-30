"""Issue #118: versioned configuration files and Markdown details on log sources."""

import subprocess

import pytest

from app import configs
from tests.test_gitsync import (  # noqa: F401  # noqa: F401 (fixtures)
    _wait_for_sync,
    git,
    git_admin,
    human_push,
    pull_admin,
    remote,
)

CHECKS = ("intake", "configuration", "filtering", "responsibilities")


@pytest.fixture
def analyst(make_user):
    return make_user("analyst")


@pytest.fixture
def auditor(make_user):
    return make_user("auditor")


def source(client, name="Firewall 118"):
    r = client.post("/api/references/log_source", json={"name": name})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def base(sid):
    return f"/api/log-sources/{sid}/config-files"


def create(client, sid, name="cribl.json", fmt="json", content="", platform="cribl", **kw):
    r = client.post(
        base(sid),
        json={"name": name, "format": fmt, "platform": platform, "content": content, **kw},
    )
    assert r.status_code == 201, r.text
    return r.json()


def commit(client, sid, fid, content, message="Change", base_sha=None):
    return client.put(
        f"{base(sid)}/{fid}/config",
        json={"content": content, "message": message, "base_sha": base_sha},
    )


def test_create_commit_history_diff_restore_tag(analyst):
    sid = source(analyst)
    f = create(analyst, sid, content='{"a": 1}\n', message="Initial pipeline")
    assert f["head"]["rev"] == 1 and f["head"]["message"] == "Initial pipeline"
    fid, sha1 = f["id"], f["head"]["sha"]

    r = commit(analyst, sid, fid, '{"a": 2}\n', "Raise a", sha1)
    assert r.status_code == 201, r.text
    sha2 = r.json()["sha"]
    # a save based on an outdated version is refused with the diff, like a rejected push
    r = commit(analyst, sid, fid, '{"a": 3}\n', "Late", sha1)
    assert r.status_code == 409
    assert r.json()["head"]["rev"] == 2 and r.json()["diff"]["added"] == 1
    # nothing to commit
    assert commit(analyst, sid, fid, '{"a": 2}\n', "Same", sha2).status_code == 422

    hist = analyst.get(f"{base(sid)}/{fid}/history").json()
    assert [c["rev"] for c in hist] == [2, 1]
    d = analyst.get(f"{base(sid)}/{fid}/diff?to=r2&from=r1").json()
    assert (d["added"], d["removed"]) == (1, 1)

    r = analyst.post(f"{base(sid)}/{fid}/restore/r1", json={})
    assert r.status_code == 201 and r.json()["rev"] == 3
    assert analyst.get(f"{base(sid)}/{fid}/config").json()["content"] == '{"a": 1}\n'

    r = analyst.post(f"{base(sid)}/{fid}/tags", json={"name": "prod", "ref": "r2"})
    assert r.status_code == 201 and r.json()["tags"][0]["name"] == "prod"
    assert analyst.post(f"{base(sid)}/{fid}/tags", json={"name": "prod"}).status_code == 409

    dl = analyst.get(f"{base(sid)}/{fid}/download?ref=r2")
    assert dl.text == '{"a": 2}\n'
    assert 'filename="cribl-r2.json"' in dl.headers["content-disposition"]
    assert (
        analyst.get(f"{base(sid)}/{fid}/download")
        .headers["content-type"]
        .startswith("application/json")
    )


@pytest.mark.parametrize(
    "fmt,bad,good",
    [
        ("json", '{"a": ', '{"a": 1}'),
        ("yaml", "a: [1, 2\nb: 3", "a: [1, 2]\nb: 3\n"),
        ("xml", "<a><b></a>", "<a><b/></a>"),
    ],
)
def test_syntax_check_per_format(analyst, fmt, bad, good):
    sid = source(analyst, f"Syntax {fmt}")
    r = analyst.post(base(sid), json={"name": f"x.{fmt}", "format": fmt, "content": bad})
    assert r.status_code == 422 and f"Invalid {configs.FORMAT_LABEL[fmt]}" in r.json()["detail"]
    f = create(analyst, sid, f"x.{fmt}", fmt, good)
    r = commit(analyst, sid, f["id"], bad, "Break", f["head"]["sha"])
    assert r.status_code == 422
    v = analyst.post("/api/config/validate", json={"content": bad, "format": fmt}).json()
    assert v["valid"] is False and v["error"]
    assert analyst.post("/api/config/validate", json={"content": good, "format": fmt}).json()[
        "valid"
    ]


def test_plain_text_is_not_checked_and_xml_entities_are_refused(analyst):
    sid = source(analyst, "Text 118")
    f = create(analyst, sid, "rsyslog.conf", "text", "{ not json <a>\n")
    assert f["head"]["rev"] == 1
    bomb = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><x>&a;</x>'
    assert not configs.check_xml(bomb).valid


def test_names_unique_case_insensitive_and_valid(analyst):
    sid = source(analyst, "Names 118")
    create(analyst, sid, "Cribl.json")
    r = analyst.post(base(sid), json={"name": "cribl.JSON", "format": "json"})
    assert r.status_code == 409
    for bad in ("../x", ".hidden", "a/b", "a..b"):
        assert analyst.post(base(sid), json={"name": bad}).status_code == 422, bad
    # another log source may use the same name
    create(analyst, source(analyst, "Other 118"), "cribl.json")


def test_rename_details_archive_restore(analyst, auditor):
    sid = source(analyst, "Archive 118")
    f = create(analyst, sid, "winlogbeat.yaml", "yaml", "a: 1\n", platform="agent")
    fid = f["id"]
    r = analyst.patch(
        f"{base(sid)}/{fid}", json={"name": "winlogbeat.yml", "description": "On the DCs"}
    )
    assert r.status_code == 200 and r.json()["name"] == "winlogbeat.yml"
    ev = analyst.get(f"{base(sid)}/{fid}/events").json()
    assert [e["kind"] for e in ev][:2] == ["details", "renamed"]
    assert ev[1]["changes"]["name"] == ["winlogbeat.yaml", "winlogbeat.yml"]

    # the auditor reads but cannot change anything
    assert auditor.get(base(sid)).status_code == 200
    assert auditor.post(f"{base(sid)}/{fid}/archive").status_code == 403
    assert commit(auditor, sid, fid, "a: 2\n", "x", f["head"]["sha"]).status_code == 403

    r = analyst.post(f"{base(sid)}/{fid}/archive")
    assert r.status_code == 200 and r.json()["archived"]
    assert analyst.get(base(sid)).json() == []
    assert len(analyst.get(f"{base(sid)}?archived=true").json()) == 1
    # archived files are read only and keep their name
    assert commit(analyst, sid, fid, "a: 2\n", "x", f["head"]["sha"]).status_code == 409
    assert analyst.post(base(sid), json={"name": "WINLOGBEAT.yml"}).status_code == 409

    r = analyst.post(f"{base(sid)}/{fid}/unarchive")
    assert r.status_code == 200 and not r.json()["archived"]
    kinds = [e["kind"] for e in analyst.get(f"{base(sid)}/{fid}/events").json()]
    assert kinds[:2] == ["restored", "archived"] and kinds[-1] == "created"


def test_file_limit(analyst, monkeypatch):
    from app.api import log_source_configs

    monkeypatch.setattr(log_source_configs, "MAX_FILES", 2)
    sid = source(analyst, "Limit 118")
    create(analyst, sid, "a.txt", "text")
    b = create(analyst, sid, "b.txt", "text")
    assert analyst.post(base(sid), json={"name": "c.txt"}).status_code == 422
    analyst.post(f"{base(sid)}/{b['id']}/archive")
    create(analyst, sid, "c.txt", "text")
    assert analyst.post(f"{base(sid)}/{b['id']}/unarchive").status_code == 422


def test_details_and_counts_in_overview(analyst):
    sid = source(analyst, "Details 118")
    r = analyst.put(
        f"/api/log-sources/{sid}/profile", json={"owner": "net", "details": "**Palo Alto**"}
    )
    assert r.status_code == 200 and r.json()["details"] == "**Palo Alto**"
    # a profile save without details keeps them
    r = analyst.put(f"/api/log-sources/{sid}/profile", json={"owner": "network"})
    assert r.json()["details"] == "**Palo Alto**"
    create(analyst, sid, "a.json", content="{}")
    create(analyst, sid, "b.json")
    rows = analyst.get("/api/log-sources/verification").json()
    row = next(x for x in rows if x["id"] == sid)
    assert row["config_files"] == 2 and row["owner"] == "network"


def test_verification_lists_and_tags_file_versions(analyst):
    sid = source(analyst, "Verify 118")
    a = create(analyst, sid, "a.json", content='{"v": 1}')
    create(analyst, sid, "empty.json")  # no version yet: not listed
    ok = {c: {"result": "ok", "note": ""} for c in CHECKS}
    r = analyst.post(f"/api/log-sources/{sid}/verify", json={"checks": ok})
    assert r.status_code == 201, r.text
    files = r.json()["config_files"]
    assert [(f["name"], f["rev"]) for f in files] == [("a.json", 1)]
    assert files[0]["tag"].startswith("verified-")
    tags = analyst.get(f"{base(sid)}/{a['id']}/history").json()[0]["tags"]
    assert [t["name"] for t in tags] == [files[0]["tag"]]
    # a second check on the same day gets its own tag; a check with issues tags nothing
    r = analyst.post(f"/api/log-sources/{sid}/verify", json={"checks": ok})
    assert r.json()["config_files"][0]["tag"].endswith("-2")
    bad = {**ok, "configuration": {"result": "issues", "note": "drift"}}
    r = analyst.post(f"/api/log-sources/{sid}/verify", json={"checks": bad})
    assert r.json()["config_files"][0]["tag"] is None
    hist = analyst.get(f"/api/log-sources/{sid}/verifications").json()
    assert hist[0]["config_files"][0]["name"] == "a.json"


def test_deleting_the_log_source_deletes_its_files(admin):
    sid = source(admin, "Delete 118")
    create(admin, sid, "a.json", content="{}")
    r = admin.delete(f"/api/references/log_source/{sid}")
    assert r.status_code == 409 and "1 configuration files" in r.json()["detail"]
    assert admin.delete(f"/api/references/log_source/{sid}?confirm=true").status_code == 204
    assert admin.get(base(sid)).status_code == 404


def test_json_backup_and_excel(admin):
    sid = source(admin, "Backup 118")
    f = create(admin, sid, "a.yml", "yaml", "a: 1\n")
    commit(admin, sid, f["id"], "a: 2\n", "Two", f["head"]["sha"])
    admin.put(f"/api/log-sources/{sid}/profile", json={"details": "Notes"})
    data = admin.get("/api/export/json").json()
    assert data["version"] == 5
    entry = next(x for x in data["log_source_config_files"] if x["log_source"] == "Backup 118")
    assert [c["content"] for c in entry["commits"]] == ["a: 1\n", "a: 2\n"]
    assert entry["events"][0]["kind"] == "created"
    assert data["log_source_details"]["Backup 118"] == "Notes"
    assert all(c["use_case"] for c in data["config_commits"])  # no file commits in there
    assert admin.get("/api/export/excel").status_code == 200


# ---------------------------------------------------------------- git sync


def test_git_export_rename_archive_restore(git_admin, remote, tmp_path):  # noqa: F811
    a = git_admin
    sid = source(a, "Edge Firewall")
    f = create(a, sid, "cribl.json", content='{"a": 1}\n')
    commit(a, sid, f["id"], '{"a": 2}\n', "Second", f["head"]["sha"])
    a.post(f"{base(sid)}/{f['id']}/tags", json={"name": "prod", "ref": "r1"})
    s = a.post("/api/admin/git/sync").json()
    assert s["last_error"] is None, s["last_error"]
    assert s["commits_unsynced"] == 0

    clone = tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", str(remote), str(clone)], check=True)
    path = clone / "logsources/edge-firewall/cribl.json"
    assert path.read_text() == '{"a": 2}\n'
    assert git(clone, "log", "-1", "--format=%s") == "logsources/edge-firewall/cribl.json: Second"
    assert (
        git(
            clone,
            "show",
            "logsources/edge-firewall/cribl.json/prod:logsources/edge-firewall/cribl.json",
        )
        == '{"a": 1}'
    )

    # rename: the file moves without a new version
    a.patch(f"{base(sid)}/{f['id']}", json={"name": "cribl pipeline.json"})
    assert a.post("/api/admin/git/sync").json()["last_error"] is None
    git(clone, "pull", "-q")
    assert not path.exists()
    assert (clone / "logsources/edge-firewall/cribl pipeline.json").read_text() == '{"a": 2}\n'
    assert "Vulcan-Layout: true" in git(clone, "log", "-1", "--format=%B")

    # archive removes it, restore brings it back
    a.post(f"{base(sid)}/{f['id']}/archive")
    a.post("/api/admin/git/sync")
    git(clone, "pull", "-q")
    assert not (clone / "logsources/edge-firewall/cribl pipeline.json").exists()
    a.post(f"{base(sid)}/{f['id']}/unarchive")
    s = a.post("/api/admin/git/sync").json()
    assert s["last_error"] is None and s["commits_unsynced"] == 0
    git(clone, "pull", "-q")
    assert (clone / "logsources/edge-firewall/cribl pipeline.json").exists()
    # nothing is exported twice
    n = len(git(clone, "log", "--format=%H").splitlines())
    a.post("/api/admin/git/sync")
    git(clone, "pull", "-q")
    assert len(git(clone, "log", "--format=%H").splitlines()) == n


def test_git_two_way_import(pull_admin, remote, tmp_path):  # noqa: F811
    a = pull_admin
    sid = source(a, "Proxy 118")
    f = create(a, sid, "squid.yml", "yaml", "a: 1\n")
    assert a.post("/api/admin/git/sync").json()["last_error"] is None
    clone = tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", str(remote), str(clone)], check=True)
    rel = "logsources/proxy-118/squid.yml"

    human_push(clone, {rel: "a: 2\n"}, "Tune in git")
    s = a.post("/api/admin/git/sync").json()
    assert s["last_error"] is None and s["import_notes"] == []
    head = a.get(f"{base(sid)}/{f['id']}/config").json()
    assert head["content"] == "a: 2\n" and head["head"]["author"] == "git:Grace Hopper"

    # invalid YAML and unknown files are not imported
    human_push(clone, {rel: "a: [1\n", "logsources/proxy-118/new.txt": "x\n"}, "Break")
    s = a.post("/api/admin/git/sync").json()
    notes = " ".join(s["import_notes"])
    assert "not valid YAML" in notes and "no such configuration file" in notes
    assert a.get(f"{base(sid)}/{f['id']}/config").json()["content"] == "a: 2\n"

    # the app's own layout commits (rename) are not read back as changes
    a.patch(f"{base(sid)}/{f['id']}", json={"name": "squid.yaml"})
    a.post("/api/admin/git/sync")
    s = a.post("/api/admin/git/sync").json()
    assert s["last_error"] is None
    assert len(a.get(f"{base(sid)}/{f['id']}/history").json()) == 2
