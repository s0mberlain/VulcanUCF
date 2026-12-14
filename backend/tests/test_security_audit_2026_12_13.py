"""Fixes of the security audit of 2026-12-13 (M-1, L-3, L-5)."""

import subprocess

from alembic import command
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from app import datacomponents, gitsync
from app.config import Settings
from app.db import make_engine
from app.models import L3UseCase, RetiredUsername, Task
from app.startup import alembic_config, initialize, migrate
from tests.test_oidc import idp, sign_in, sso_client  # noqa: F401 - fixtures

# ------------------------------------------------------------------ M-1 DeTT&CT YAML


def _preview(client, raw: bytes):
    return client.post("/api/log-sources/dettect/preview", files={"file": ("x.yaml", raw)})


def test_dettect_refuses_yaml_aliases(make_user):
    analyst = make_user("analyst")
    # a few kB of aliases used to expand to millions of entries (n x n)
    n = 300
    raw = (
        "file_type: data-source-administration\nlist: &L\n"
        "  - &d {data_quality: {device_completeness: 1}, products: [p]}\n"
        + "  - *d\n" * (n - 1)
        + "data_sources:\n  - &s {data_source_name: Process Creation, data_source: *L}\n"
        + "  - *s\n" * (n - 1)
    ).encode()
    r = _preview(analyst, raw)
    assert r.status_code == 422 and "aliases" in r.text, r.text


def test_dettect_caps_the_number_of_entries(make_user):
    analyst = make_user("analyst")
    products = ", ".join(f"p{i}" for i in range(datacomponents.MAX_DETTECT_ENTRIES + 1))
    raw = (
        "file_type: data-source-administration\ndata_sources:\n"
        "  - data_source_name: Process Creation\n"
        f"    data_source: [{{products: [{products}]}}]\n"
    ).encode()
    r = _preview(analyst, raw)
    assert r.status_code == 422 and "more than" in r.text, r.text


def test_dettect_normal_file_still_works(make_user):
    analyst = make_user("analyst")
    raw = (
        b"file_type: data-source-administration\ndata_sources:\n"
        b"  - data_source_name: Process Creation\n"
        b"    data_source: [{products: [Sysmon], data_quality: {device_completeness: 4}}]\n"
    )
    r = _preview(analyst, raw)
    assert r.status_code == 200 and len(r.json()["entries"]) == 1, r.text


# ------------------------------------------------------------------ L-3 names of deleted accounts


def _user_id(admin, name: str) -> int:
    return next(u["id"] for u in admin.get("/api/users").json() if u["username"] == name)


def test_name_of_a_deleted_account_is_not_given_again(admin):
    body = {"username": "bob", "role": "analyst", "password": "analyst-password-123"}
    assert admin.post("/api/users", json=body).status_code == 201
    assert admin.delete(f"/api/users/{_user_id(admin, 'bob')}").status_code == 204
    r = admin.post("/api/users", json=body)
    assert r.status_code == 409 and "deleted account" in r.text


def test_token_account_skips_retired_names(admin):
    r = admin.post("/api/integrations/tokens", json={"name": "splunk", "role": "analyst"})
    assert r.status_code == 201, r.text
    assert admin.delete(f"/api/users/{_user_id(admin, 'svc-splunk')}").status_code == 204
    r = admin.post("/api/integrations/tokens", json={"name": "splunk", "role": "analyst"})
    assert r.status_code == 201 and r.json()["username"] == "svc-splunk-2", r.text


def test_sso_does_not_reuse_a_deleted_name(sso_client, idp):  # noqa: F811
    sign_in(sso_client, idp, {"sub": "u-1", "preferred_username": "jana", "groups": ["Audit"]})
    assert sso_client.get("/api/auth/me").json()["username"] == "jana"
    sso_client.post("/api/auth/logout")
    sso_client.post("/api/auth/login", json={"username": "admin", "password": "admin-password-123"})
    assert sso_client.delete(f"/api/users/{_user_id(sso_client, 'jana')}").status_code == 204
    sso_client.post("/api/auth/logout")
    # another identity with the same name does not get the old account's records
    r = sign_in(sso_client, idp, {"sub": "u-2", "preferred_username": "jana", "groups": ["Audit"]})
    assert r.headers["location"].endswith("sso_error=name_taken")
    assert sso_client.get("/api/auth/me").status_code == 401


def test_migration_0034_retires_authors_without_account(db_url):
    s = Settings(database_url=db_url, admin_password="admin-password-123", snapshot_schedule="off")
    engine = make_engine(db_url)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    initialize(engine, factory, s)
    cfg = alembic_config(str(engine.url.render_as_string(hide_password=False)))
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, "0033")
    with factory() as db:
        rule = db.scalar(select(L3UseCase).limit(1))
        db.add(Task(l3_id=rule.id, title="old", created_by="ghost"))
        db.add(Task(l3_id=rule.id, title="mine", created_by="admin"))
        db.commit()
    migrate(engine)
    with factory() as db:
        assert set(db.scalars(select(RetiredUsername.username))) == {"ghost"}
    engine.dispose()


# ------------------------------------------------------------------ L-5 git token


def test_git_token_is_not_on_the_command_line(settings, tmp_path, monkeypatch):
    settings.git_remote_url = "https://git.example.com/soc/uc.git"
    settings.git_token = "tok-secret-value"
    settings.git_workdir = tmp_path / "work"
    repo = gitsync.Repo(settings)
    repo.dir.mkdir(parents=True)
    subprocess.run(["git", "init", "-q"], cwd=repo.dir, check=True)

    seen = []
    real_run = subprocess.run

    def spy(cmd, *a, **kw):
        seen.append(cmd)
        return real_run(cmd, *a, **kw)

    monkeypatch.setattr(gitsync.subprocess, "run", spy)
    # git reads the header from the environment of the call ...
    header = repo.git("config", "--get", "http.extraHeader", remote=True)
    assert header.startswith("Authorization: Basic ")
    # ... but the credentials are not in the argument list
    assert seen and all("Authorization" not in " ".join(c) for c in seen)
    # and calls that do not talk to the remote get no credentials at all
    assert not repo.ok("config", "--get", "http.extraHeader")
