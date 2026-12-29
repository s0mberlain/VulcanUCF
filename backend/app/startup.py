"""Database migrations and first-run setup."""

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import Connection, Engine

from app import risk_exceptions
from app.config import Settings
from app.db import exclusive, wait_for_db
from app.interviews import ensure_default_mapping
from app.seed import ensure_admin, seed_catalogue

log = logging.getLogger("vulcan.startup")
MIGRATIONS = Path(__file__).resolve().parent / "migrations"


def alembic_config(url: str) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS))
    cfg.set_main_option("sqlalchemy.url", url)
    return cfg


@contextmanager
def migration_connection(engine: Engine) -> Iterator[Connection]:
    """A connection in a transaction for running migrations.

    On SQLite most ALTER operations rebuild the table (copy, DROP, rename). With foreign keys
    on, the DROP fires ON DELETE CASCADE and deletes every row that points at the table, so a
    migration that rebuilds l3_use_cases would wipe verifications and config history. SQLite
    only changes the pragma outside a transaction, so it is turned off before the transaction
    starts, and the connection is thrown away afterwards instead of going back to the pool
    with foreign keys off.
    """
    with engine.connect() as conn:
        if conn.dialect.name != "sqlite":
            with conn.begin():
                yield conn
            return
        try:
            conn.exec_driver_sql("PRAGMA foreign_keys=OFF")
            conn.commit()
            if conn.exec_driver_sql("PRAGMA foreign_keys").scalar() != 0:
                raise RuntimeError("Could not turn off SQLite foreign keys for the migration")
            conn.commit()
            with conn.begin():
                yield conn
                broken = conn.exec_driver_sql("PRAGMA foreign_key_check").fetchall()
                if broken:
                    tables = sorted({row[0] for row in broken})
                    log.warning(
                        "%d rows point at missing rows after the migration (tables: %s)",
                        len(broken),
                        ", ".join(tables),
                    )
        finally:
            conn.invalidate()


def migrate(engine: Engine) -> None:
    cfg = alembic_config(str(engine.url.render_as_string(hide_password=False)))
    with migration_connection(engine) as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "head")


def ensure_sqlite_dir(url: str) -> None:
    prefix = "sqlite:///"
    if url.startswith(prefix) and ":memory:" not in url:
        Path(url[len(prefix) :]).parent.mkdir(parents=True, exist_ok=True)


def initialize(engine: Engine, session_factory, settings: Settings) -> None:
    ensure_sqlite_dir(settings.database_url)
    wait_for_db(engine, settings.db_wait_seconds)
    # With several replicas on one PostgreSQL, only one migrates and seeds at a time.
    with exclusive(engine, "startup"):
        migrate(engine)
        with session_factory() as db:
            fresh = seed_catalogue(db)
            ensure_admin(db, settings)
            ensure_default_mapping(db)
            # accepted findings and "not applicable" suggestions from before PROJ-11, once
            risk_exceptions.import_old(db, settings)
            if fresh and settings.demo_data:
                from app.demo import apply_demo_data

                apply_demo_data(
                    db, settings.demo_seed, default_interval=settings.default_verification_days
                )
