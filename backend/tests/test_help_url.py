"""#126: HELP_URL links the organisation's own documentation from the Help page."""

import pytest
from fastapi.testclient import TestClient

from app.main import create_app


def test_no_help_url_by_default(anon):
    assert anon.get("/api/auth/config").json()["help_url"] is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("https://wiki.example.org/soc", "https://wiki.example.org/soc"),
        ("  http://intranet/soc-help  ", "http://intranet/soc-help"),
        ("javascript:alert(1)", None),
        ("wiki.example.org", None),
        ("", None),
    ],
)
def test_help_url_only_http(settings, value, expected):
    with TestClient(create_app(settings.model_copy(update={"help_url": value}))) as c:
        assert c.get("/api/auth/config").json()["help_url"] == expected
