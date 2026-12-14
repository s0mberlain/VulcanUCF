"""Names of deleted accounts are never given to a new account (security audit 2026-12-13, L-3)

Tests, test files, rounds and tasks record their author by user name, and the app decides who
may change or remove them by comparing that name. A new account with the name of a deleted one
would take over those rights. The table lists the names that are no longer available; it starts
with every author name of those records that has no account any more.

Revision ID: 0034
Revises: 0033
Create Date: 2026-12-13 10:00:00
"""

from collections.abc import Sequence
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision: str = "0034"
down_revision: str | None = "0033"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# (table, column) pairs whose user names decide who may change a record
OWNER_COLUMNS = (
    ("test_cases", "created_by"),
    ("test_cases", "red_by"),
    ("test_attachments", "uploaded_by"),
    ("test_rounds", "opened_by"),
    ("tasks", "created_by"),
    ("interview_attachments", "uploaded_by"),
)


def upgrade() -> None:
    op.create_table(
        "retired_usernames",
        sa.Column("username", sa.String(64), primary_key=True),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=False),
    )
    conn = op.get_bind()
    users = set(conn.execute(sa.text("SELECT username FROM users")).scalars())
    names: set[str] = set()
    for table, column in OWNER_COLUMNS:
        names |= {
            n
            for n in conn.execute(sa.text(f"SELECT DISTINCT {column} FROM {table}")).scalars()
            if n
        }
    gone = sorted(n for n in names - users if len(n) <= 64)
    if gone:
        retired = sa.table(
            "retired_usernames",
            sa.column("username", sa.String),
            sa.column("retired_at", sa.DateTime(timezone=True)),
        )
        now = datetime.now(UTC)
        conn.execute(sa.insert(retired), [{"username": n, "retired_at": now} for n in gone])


def downgrade() -> None:
    op.drop_table("retired_usernames")
