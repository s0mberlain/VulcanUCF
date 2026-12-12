"""Versioned configuration files and Markdown details on log sources (issue #118)

Revision ID: 0032
Revises: 0031
Create Date: 2026-12-11 22:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0032"
down_revision: str | None = "0031"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "log_source_config_files",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "item_id",
            sa.Integer(),
            sa.ForeignKey("reference_items.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("platform", sa.String(16), nullable=False),
        sa.Column("format", sa.String(8), nullable=False),
        sa.Column("description", sa.String(500), nullable=False),
        sa.Column("archived", sa.Boolean(), nullable=False),
        sa.Column("created_by", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("git_path", sa.String(400), nullable=True),
        sa.UniqueConstraint("item_id", "name", name="uq_log_source_config_files_name"),
    )
    op.create_table(
        "log_source_config_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "file_id",
            sa.Integer(),
            sa.ForeignKey("log_source_config_files.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("changes", sa.JSON(), nullable=False),
        sa.Column("username", sa.String(64), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
    )
    # A table rebuild on SQLite: safe since the migration runner turns foreign keys off
    # (app/startup.py migration_connection), so config_tags rows survive.
    with op.batch_alter_table("config_commits") as batch:
        batch.add_column(sa.Column("ls_file_id", sa.Integer(), nullable=True))
        batch.create_foreign_key(
            "fk_config_commits_ls_file_id_log_source_config_files",
            "log_source_config_files",
            ["ls_file_id"],
            ["id"],
            ondelete="CASCADE",
        )
        batch.create_unique_constraint("uq_config_commits_ls_file_rev", ["ls_file_id", "rev"])
        batch.create_index("ix_config_commits_ls_file_id", ["ls_file_id"])
    # plain ADD COLUMN with a default: no table rebuild
    op.add_column(
        "log_source_profiles",
        sa.Column("details", sa.Text(), nullable=False, server_default=""),
    )
    op.add_column(
        "log_source_verifications",
        sa.Column("config_files", sa.JSON(), nullable=False, server_default="[]"),
    )


def downgrade() -> None:
    with op.batch_alter_table("log_source_verifications") as batch:
        batch.drop_column("config_files")
    with op.batch_alter_table("log_source_profiles") as batch:
        batch.drop_column("details")
    op.execute("DELETE FROM config_commits WHERE ls_file_id IS NOT NULL")
    with op.batch_alter_table("config_commits") as batch:
        batch.drop_index("ix_config_commits_ls_file_id")
        batch.drop_constraint("uq_config_commits_ls_file_rev", type_="unique")
        batch.drop_constraint(
            "fk_config_commits_ls_file_id_log_source_config_files", type_="foreignkey"
        )
        batch.drop_column("ls_file_id")
    op.drop_table("log_source_config_events")
    op.drop_table("log_source_config_files")
