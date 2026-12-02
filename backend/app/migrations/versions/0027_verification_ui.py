"""Verification UI: sources, targets and rule hits per round, follow-up campaigns (PROJ-7)

Revision ID: 0027
Revises: 0026
Create Date: 2026-12-01 12:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0027"
down_revision: str | None = "0026"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("test_rounds") as batch:
        batch.add_column(sa.Column("sources", sa.JSON(), nullable=False, server_default="[]"))
        batch.add_column(sa.Column("targets", sa.JSON(), nullable=False, server_default="[]"))
        batch.add_column(sa.Column("rule_hits", sa.JSON(), nullable=False, server_default="{}"))
    with op.batch_alter_table("campaigns") as batch:
        batch.add_column(sa.Column("follow_up_of_id", sa.Integer(), nullable=True))
        batch.create_foreign_key(
            "fk_campaigns_follow_up_of_id_campaigns",
            "campaigns",
            ["follow_up_of_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch.create_index("ix_campaigns_follow_up_of_id", ["follow_up_of_id"])


def downgrade() -> None:
    with op.batch_alter_table("campaigns") as batch:
        batch.drop_index("ix_campaigns_follow_up_of_id")
        batch.drop_constraint("fk_campaigns_follow_up_of_id_campaigns", type_="foreignkey")
        batch.drop_column("follow_up_of_id")
    with op.batch_alter_table("test_rounds") as batch:
        batch.drop_column("rule_hits")
        batch.drop_column("targets")
        batch.drop_column("sources")
