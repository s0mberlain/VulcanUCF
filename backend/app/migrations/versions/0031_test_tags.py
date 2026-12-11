"""Tags on tests, campaigns and library templates (issue #114)

Revision ID: 0031
Revises: 0030
Create Date: 2026-12-11 20:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0031"
down_revision: str | None = "0030"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLES = ("test_cases", "campaigns", "test_templates")


def upgrade() -> None:
    # a plain ADD COLUMN with a default: no table rebuild on SQLite (no batch mode needed)
    for table in TABLES:
        op.add_column(table, sa.Column("tags", sa.JSON(), nullable=False, server_default="[]"))


def downgrade() -> None:
    for table in TABLES:
        with op.batch_alter_table(table) as b:
            b.drop_column("tags")
