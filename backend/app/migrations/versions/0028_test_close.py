"""Close a test once red and blue are done (PROJ-8)

Revision ID: 0028
Revises: 0027
Create Date: 2026-12-02 12:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0028"
down_revision: str | None = "0027"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("test_cases") as batch:
        batch.add_column(sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("closed_by", sa.String(64), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("test_cases") as batch:
        batch.drop_column("closed_by")
        batch.drop_column("closed_at")
