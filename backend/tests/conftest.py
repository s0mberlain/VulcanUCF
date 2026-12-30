import os

# Startup refuses a missing or weak SECRET_KEY (app/config.py); tests use a fixed strong one.
os.environ.setdefault("SECRET_KEY", "test-secret-key-0123456789-abcdefghijklmnop")

import shutil

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, make_url, text
from sqlalchemy.orm import sessionmaker

from app import security
from app.config import Settings
from app.db import make_engine
from app.main import create_app
from app.startup import initialize

ADMIN_PW = "admin-password-123"

# Cheap password hashes: the suite signs in hundreds of times. Hashes still carry their own
# parameters, so verification works the same way; production keeps the argon2 defaults.
security._hasher = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)


# Run the suite against PostgreSQL with TEST_DATABASE_URL=postgresql+psycopg://user:pw@host/db.
# The user needs CREATEDB: each test gets a fresh database named after the one in the URL (one per
# pytest-xdist worker), and the app fixtures clone it from a migrated and seeded template.
PG_URL = os.environ.get("TEST_DATABASE_URL", "")
# gw0, gw1, ... under pytest-xdist; empty in a plain run
WORKER = os.environ.get("PYTEST_XDIST_WORKER", "")


def _pg_url(suffix: str) -> str:
    """TEST_DATABASE_URL with this worker's database name, plus an optional suffix."""
    url = make_url(PG_URL)
    name = "_".join(p for p in (url.database, WORKER, suffix) if p)
    return url.set(database=name).render_as_string(hide_password=False)


def _pg_recreate(name_url: str, template_url: str | None = None) -> str:
    """Drop and create the database of `name_url`, empty or as a copy of `template_url`."""
    url = make_url(name_url)
    admin = create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        # FORCE: engines of earlier tests may still hold pooled connections
        conn.execute(text(f'DROP DATABASE IF EXISTS "{url.database}" WITH (FORCE)'))
        template = f' TEMPLATE "{make_url(template_url).database}"' if template_url else ""
        conn.execute(text(f'CREATE DATABASE "{url.database}"{template}'))
    admin.dispose()
    return name_url


@pytest.fixture
def db_url(tmp_path) -> str:
    """An empty database."""
    if PG_URL:
        return _pg_recreate(_pg_url(""))
    return f"sqlite:///{tmp_path}/test.db"


@pytest.fixture(scope="session")
def _db_template(tmp_path_factory) -> str:
    """One migrated and seeded database per test run (and worker); each test starts from a copy
    of it instead of running all migrations and the catalogue seed again."""
    if PG_URL:
        url = _pg_recreate(_pg_url("template"))
        static = tmp_path_factory.mktemp("template") / "static"
    else:
        path = tmp_path_factory.mktemp("template") / "template.db"
        url, static = f"sqlite:///{path}", path.parent / "static"
    s = _settings(url, static)
    engine = make_engine(s.database_url, s)
    initialize(engine, sessionmaker(bind=engine, expire_on_commit=False), s)
    if not PG_URL:
        with engine.connect() as conn:  # everything in the main file, nothing left in the WAL
            conn.execute(text("PRAGMA wal_checkpoint(TRUNCATE)"))
    engine.dispose()  # a template database must have no open connections
    return url if PG_URL else str(path)


@pytest.fixture
def app_db_url(request, tmp_path) -> str:
    """The database the app fixtures use: a copy of the template."""
    template = request.getfixturevalue("_db_template")
    if PG_URL:
        return _pg_recreate(_pg_url(""), template)
    target = tmp_path / "app.db"
    shutil.copyfile(template, target)
    return f"sqlite:///{target}"


def _settings(url: str, static_dir) -> Settings:
    return Settings(
        database_url=url,
        static_dir=static_dir,
        admin_user="admin",
        admin_password=ADMIN_PW,
        snapshot_schedule="off",
        allow_demo_data=True,
        update_check=False,
    )


@pytest.fixture
def settings(tmp_path, app_db_url) -> Settings:
    return _settings(app_db_url, tmp_path / "static")


@pytest.fixture
def app(settings):
    return create_app(settings)


@pytest.fixture
def anon(app):
    with TestClient(app) as c:
        yield c


def login(client: TestClient, username: str, password: str) -> TestClient:
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return client


@pytest.fixture
def admin(app):
    with TestClient(app) as c:
        yield login(c, "admin", ADMIN_PW)


@pytest.fixture
def make_user(app, admin):
    clients = []

    def _make(role: str, username: str | None = None) -> TestClient:
        username = username or f"{role}1"
        pw = f"{role}-password-123"
        r = admin.post("/api/users", json={"username": username, "role": role, "password": pw})
        assert r.status_code == 201, r.text
        c = TestClient(app)
        clients.append(c)
        return login(c, username, pw)

    yield _make
    for c in clients:
        c.close()
