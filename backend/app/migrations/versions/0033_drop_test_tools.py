"""Drop the "Tools" field of tests and library templates; its text becomes tags (issue #116)

The field was a single line of free text that nothing filtered, counted or exported. Tags
(issue #114) do the job better, so every tool listed in it becomes a tag "tool:<name>". Text
that does not fit as tags (a name over 40 characters, or more than 20 tags on the item) is kept
at the end of "Prerequisites and cleanup", so nothing is lost.

Revision ID: 0033
Revises: 0032
Create Date: 2026-12-12 08:00:00
"""

import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0033"
down_revision: str | None = "0032"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLES = ("test_cases", "test_templates")
TAG_TABLES = ("test_cases", "campaigns", "test_templates")
PREFIX = "tool:"
# the limits of app/tags.py, copied: a migration must not change when the app does
MAX_LEN = 40
MAX_TAGS = 20
_SPLIT = re.compile(r"[,;\n]")
_SPACE = re.compile(r"\s+")


def tool_tags(tools: str) -> list[str]:
    """ "Mimikatz, PowerShell" -> ["tool:Mimikatz", "tool:PowerShell"]."""
    out = []
    for part in _SPLIT.split(tools):
        part = _SPACE.sub(" ", part).strip()
        if part:
            out.append(PREFIX + part)
    return out


def merge(tags: list[str], new: list[str], spelling: dict[str, str]) -> tuple[list[str], bool]:
    """The tags with the new ones added, in the spelling already in use, and whether all fit."""
    have = {t.casefold() for t in tags}
    out, fits = list(tags), True
    for tag in new:
        key = tag.casefold()
        if key in have:
            continue
        if len(tag) > MAX_LEN or len(out) >= MAX_TAGS:
            fits = False
            continue
        tag = spelling.setdefault(key, tag)
        have.add(key)
        out.append(tag)
    return out, fits


def upgrade() -> None:
    conn = op.get_bind()
    spelling: dict[str, str] = {}
    for name in TAG_TABLES:
        table = sa.table(name, sa.column("tags", sa.JSON()))
        for tags in conn.execute(sa.select(table.c.tags)).scalars():
            for tag in tags or []:
                spelling.setdefault(tag.casefold(), tag)

    for name in TABLES:
        table = sa.table(
            name,
            sa.column("id", sa.Integer()),
            sa.column("tools", sa.String()),
            sa.column("tags", sa.JSON()),
            sa.column("prerequisites", sa.Text()),
        )
        rows = conn.execute(
            sa.select(table.c.id, table.c.tools, table.c.tags, table.c.prerequisites).where(
                table.c.tools != ""
            )
        ).all()
        for row_id, tools, tags, prerequisites in rows:
            tools = (tools or "").strip()
            if not tools:
                continue
            new_tags, fits = merge(list(tags or []), tool_tags(tools), spelling)
            values: dict[str, object] = {"tags": new_tags}
            if not fits:
                note = f"Tools: {tools}"
                values["prerequisites"] = f"{prerequisites}\n\n{note}" if prerequisites else note
            conn.execute(sa.update(table).where(table.c.id == row_id).values(**values))

    for name in TABLES:
        if conn.dialect.name == "sqlite":
            # SQLite 3.35+ drops a plain column in place. Batch mode would rebuild the table, and
            # the DROP of that rebuild cascades to rounds, rules and attachments of every test
            # when foreign keys are on (alembic run by hand, without app.startup.migrate).
            op.execute(f"ALTER TABLE {name} DROP COLUMN tools")
        else:
            op.drop_column(name, "tools")


def downgrade() -> None:
    # the tool tags stay tags: the column comes back empty
    for name in TABLES:
        op.add_column(name, sa.Column("tools", sa.String(500), nullable=False, server_default=""))
