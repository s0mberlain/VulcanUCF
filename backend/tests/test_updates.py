"""Running version and the admin "new version available" banner (buildinfo.py, updates.py)."""

import pytest
from fastapi.testclient import TestClient

from app import buildinfo, updates
from app.main import create_app
from tests.conftest import ADMIN_PW, login


def test_describe_parsing():
    r = buildinfo.from_describe("v1.2.0", "abc123", "2026-12-11T10:00:00Z")
    assert (r.version, r.release, r.kind, r.commit) == ("1.2.0", "1.2.0", "release", "abc123")
    d = buildinfo.from_describe("V1.1.2-27-ge0e6d16")
    assert (d.version, d.release, d.kind, d.commit) == (
        "1.1.2-27-ge0e6d16",
        "1.1.2",
        "development",
        "e0e6d16",
    )
    assert buildinfo.from_describe("v1.2.0-dirty").kind == "development"
    assert buildinfo.from_describe("v1.3.0-rc1").release == "1.3.0-rc1"
    h = buildinfo.from_describe("e0e6d16")
    assert (h.kind, h.release) == ("development", None)
    assert buildinfo.from_describe("").kind == "unknown"


def test_semver_order():
    assert buildinfo.is_newer("1.2.1", "1.2.0")
    assert buildinfo.is_newer("v1.10.0", "V1.9.9")
    assert not buildinfo.is_newer("1.2.0", "1.2.0")
    assert not buildinfo.is_newer("1.1.9", "1.2.0")
    assert buildinfo.is_newer("1.2.0", "1.2.0-rc1")
    assert not buildinfo.is_newer("1.2.0-rc1", "1.2.0")
    assert buildinfo.is_newer("1.0.0", None)
    assert not buildinfo.is_newer("latest", "1.0.0")


class _Resp:
    def __init__(self, status: int, data):
        self.status_code, self._data = status, data

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def _rel(tag: str, body: str = "", **kw) -> dict:
    return {
        "tag_name": tag,
        "name": tag,
        "body": body,
        "html_url": f"https://x/{tag}",
        "published_at": "2026-12-11T10:00:00Z",
        "draft": False,
        "prerelease": False,
        **kw,
    }


def test_fetch_skips_drafts_prereleases_and_finds_security(monkeypatch):
    data = [
        _rel("v1.4.0-rc1", prerelease=True),
        _rel("v1.5.0", draft=True),
        _rel("v1.3.0", "Fixes"),
        _rel("v1.2.1", "[Security] fix login bypass"),
        _rel("not-a-version"),
    ]
    monkeypatch.setattr(updates.httpx, "get", lambda *a, **k: _Resp(200, data))
    latest = updates.fetch_latest("o/r")
    assert latest["version"] == "1.3.0" and latest["url"] == "https://x/v1.3.0"
    assert latest["security"] is False
    assert latest["security_versions"] == ["1.2.1"]


@pytest.fixture
def running(monkeypatch):
    def set_running(describe: str):
        monkeypatch.setattr(
            buildinfo, "current", lambda: buildinfo.from_describe(describe, "e0e6d16")
        )

    set_running("v1.2.0")
    return set_running


@pytest.fixture
def online(settings, monkeypatch):
    settings.update_check = True
    releases = {"data": [_rel("v1.2.0")]}
    monkeypatch.setattr(updates.httpx, "get", lambda *a, **k: _Resp(200, releases["data"]))
    return releases


@pytest.fixture
def admin_online(settings, online):
    with TestClient(create_app(settings)) as c:
        yield login(c, "admin", ADMIN_PW)


def test_version_for_signed_in_users_only(anon, make_user, running):
    assert anon.get("/api/system/version").status_code == 401
    r = make_user("auditor").get("/api/system/version")
    assert r.status_code == 200
    v = r.json()
    assert v["version"] == "1.2.0" and v["kind"] == "release" and v["commit"] == "e0e6d16"
    assert v["repo_url"] == "https://github.com/s0mberlain/VulcanUCF"


def test_update_status_admin_only(make_user):
    assert make_user("analyst").get("/api/system/update").status_code == 403


def test_check_off_by_setting(admin):
    s = admin.get("/api/system/update").json()
    assert s["enabled"] is False and s["latest"] is None and s["update_available"] is False
    assert admin.post("/api/system/update/check").status_code == 409


def test_up_to_date_then_new_release_then_dismiss(admin_online, online, running):
    s = admin_online.post("/api/system/update/check").json()
    assert s["latest"]["version"] == "1.2.0" and s["update_available"] is False

    online["data"] = [_rel("v1.3.0"), _rel("v1.2.0")]
    s = admin_online.post("/api/system/update/check").json()
    assert s["update_available"] and not s["security"] and not s["dismissed"]
    assert s["current"]["version"] == "1.2.0"

    assert (
        admin_online.post("/api/system/update/dismiss", json={"version": "1.2.9"}).status_code
        == 409
    )
    s = admin_online.post("/api/system/update/dismiss", json={"version": "1.3.0"}).json()
    assert s["dismissed"] is True
    assert admin_online.get("/api/system/update").json()["dismissed"] is True

    # a newer release brings the banner back
    online["data"] = [_rel("v1.3.1"), _rel("v1.3.0")]
    s = admin_online.post("/api/system/update/check").json()
    assert s["update_available"] and not s["dismissed"]


def test_security_release_cannot_be_dismissed(admin_online, online, running):
    # 1.2.1 fixed a security problem, 1.3.0 is a normal release after it
    online["data"] = [_rel("v1.3.0"), _rel("v1.2.1", "[security] session fixation")]
    s = admin_online.post("/api/system/update/check").json()
    assert s["update_available"] and s["security"]
    assert (
        admin_online.post("/api/system/update/dismiss", json={"version": "1.3.0"}).status_code
        == 409
    )
    # already past the security release: a normal update
    running("v1.2.1")
    assert admin_online.get("/api/system/update").json()["security"] is False


def test_development_build_is_not_nagged(admin_online, online, running):
    running("v1.2.0-4-gabcdef0")
    s = admin_online.post("/api/system/update/check").json()
    assert s["current"]["kind"] == "development" and s["update_available"] is False


def test_failed_check_keeps_last_known_release(admin_online, online, running, monkeypatch):
    online["data"] = [_rel("v1.3.0")]
    admin_online.post("/api/system/update/check")

    def boom(*a, **k):
        raise OSError("proxy refused")

    monkeypatch.setattr(updates.httpx, "get", boom)
    s = admin_online.post("/api/system/update/check").json()
    assert "proxy refused" in s["last_error"]
    assert s["latest"]["version"] == "1.3.0" and s["update_available"]


def test_anonymous_version_endpoint_hides_version(anon):
    assert anon.get("/api/version").json() == {"name": "Vulcan UCF"}
