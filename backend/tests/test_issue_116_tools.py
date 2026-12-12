"""Issue #116: the "Tools" field of tests and templates is gone; its text became tags."""

from datetime import date

from alembic import command
from sqlalchemy import select, text
from sqlalchemy.orm import sessionmaker

from app.config import Settings
from app.db import make_engine
from app.models import Campaign, TestCase, TestTemplate
from app.startup import alembic_config, initialize, migrate, migration_connection
from tests.test_proj3_tests import campaign


def test_api_has_no_tools_field(admin):
    c = campaign(admin)
    r = admin.post(
        f"/api/campaigns/{c['id']}/tests",
        json={"title": "x", "technique": "", "tools": "Mimikatz"},  # old clients: ignored
    )
    assert r.status_code == 201, r.text
    assert "tools" not in r.json()
    r = admin.post("/api/library", json={"title": "t", "technique": ""})
    assert r.status_code == 201, r.text
    assert "tools" not in r.json()


def test_migration_0033_turns_tools_into_tags(db_url):
    s = Settings(database_url=db_url, admin_password="admin-password-123", snapshot_schedule="off")
    engine = make_engine(db_url)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    initialize(engine, factory, s)
    with factory() as db:
        c = Campaign(
            name="C",
            planned_start=date(2026, 12, 1),
            planned_end=date(2026, 12, 31),
            created_by="x",
            tags=["TOOL:mimikatz"],
        )
        db.add(c)
        db.flush()
        tests = [
            TestCase(campaign_id=c.id, title="a", technique="", created_by="x", tags=["Q4"]),
            TestCase(
                campaign_id=c.id, title="b", technique="", created_by="x", prerequisites="Admin"
            ),
            TestCase(
                campaign_id=c.id,
                title="c",
                technique="",
                created_by="x",
                tags=[f"t{i}" for i in range(19)],
            ),
            TestCase(campaign_id=c.id, title="d", technique="", created_by="x"),
        ]
        db.add_all(tests)
        db.add(TestTemplate(title="tpl", technique="", created_by="x"))
        db.commit()
        ids = [t.id for t in tests]

    cfg = alembic_config(str(engine.url.render_as_string(hide_password=False)))
    with migration_connection(engine) as conn:
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, "0032")
    tools = {
        ids[0]: "Mimikatz, PowerShell; mimikatz",
        ids[1]: "x" * 40,  # "tool:" + 40 characters is too long for a tag
        ids[2]: "Rubeus, Certify",  # only one more tag fits
        ids[3]: "",
    }
    with engine.begin() as conn:
        for tid, value in tools.items():
            conn.execute(
                text("UPDATE test_cases SET tools = :v WHERE id = :i"), {"v": value, "i": tid}
            )
        conn.execute(text("UPDATE test_templates SET tools = 'Atomic Red Team'"))
    migrate(engine)

    with factory() as db:
        got = {t.id: t for t in db.scalars(select(TestCase).where(TestCase.id.in_(ids)))}
        # the spelling already in use (on the campaign) wins; repeats count once
        assert got[ids[0]].tags == ["Q4", "TOOL:mimikatz", "tool:PowerShell"]
        assert got[ids[0]].prerequisites == ""
        assert got[ids[1]].tags == []
        assert got[ids[1]].prerequisites == "Admin\n\nTools: " + "x" * 40
        assert got[ids[2]].tags[-1] == "tool:Rubeus" and len(got[ids[2]].tags) == 20
        assert got[ids[2]].prerequisites == "Tools: Rubeus, Certify"
        assert got[ids[3]].tags == [] and got[ids[3]].prerequisites == ""
        tpl = db.scalars(select(TestTemplate)).one()
        assert tpl.tags == ["tool:Atomic Red Team"]
    engine.dispose()
