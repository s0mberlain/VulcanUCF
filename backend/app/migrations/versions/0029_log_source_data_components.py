"""ATT&CK data components per log source (use case suggestions)

Revision ID: 0029
Revises: 0028
Create Date: 2026-12-06 14:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0029"
down_revision: str | None = "0028"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "log_source_data_components",
        sa.Column(
            "item_id",
            sa.Integer(),
            sa.ForeignKey("reference_items.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("component", sa.String(16), primary_key=True),
        sa.Column(
            "level",
            sa.Enum("full", "partial", name="data_component_level", native_enum=False, length=32),
            nullable=False,
        ),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("origin", sa.String(16), nullable=False),
        sa.Column("updated_by", sa.String(64), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    with op.batch_alter_table("log_source_profiles") as batch:
        batch.add_column(sa.Column("dc_preset", sa.String(32), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("log_source_profiles") as batch:
        batch.drop_column("dc_preset")
    op.drop_table("log_source_data_components")
