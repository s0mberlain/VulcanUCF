"""Exceptions register: risk owners, exceptions with versions, proof files and history (PROJ-11)

Only new tables: the accepted findings and "not applicable" suggestions that already exist are
taken over by app/risk_exceptions.py import_old at the first start.

Revision ID: 0035
Revises: 0034
Create Date: 2026-12-29 21:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0035"
down_revision: str | None = "0034"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "risk_owners",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("name_key", sa.String(length=255), nullable=False),
        sa.Column("department", sa.String(length=255), nullable=False),
        sa.Column("email", sa.String(length=254), nullable=True),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_risk_owners")),
        sa.UniqueConstraint("name_key", name=op.f("uq_risk_owners_name_key")),
    )
    op.create_table(
        "risk_owner_defaults",
        sa.Column("key", sa.String(length=32), nullable=False),
        sa.Column("owner_id", sa.Integer(), nullable=False),
        sa.Column("l1_id", sa.Integer(), nullable=True),
        sa.Column("source_id", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(
            ["l1_id"],
            ["l1_use_cases.id"],
            name=op.f("fk_risk_owner_defaults_l1_id_l1_use_cases"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["risk_owners.id"],
            name=op.f("fk_risk_owner_defaults_owner_id_risk_owners"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["compliance_sources.id"],
            name=op.f("fk_risk_owner_defaults_source_id_compliance_sources"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("key", name=op.f("pk_risk_owner_defaults")),
    )
    op.create_table(
        "risk_exceptions",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("gap_key", sa.String(length=400), nullable=False),
        sa.Column("live_key", sa.String(length=420), nullable=True),
        sa.Column("l3_id", sa.Integer(), nullable=True),
        sa.Column("test_id", sa.Integer(), nullable=True),
        sa.Column("item_id", sa.Integer(), nullable=True),
        sa.Column("system_id", sa.Integer(), nullable=True),
        sa.Column("driver_id", sa.Integer(), nullable=True),
        sa.Column("refs", sa.JSON(), nullable=False),
        sa.Column("code", sa.String(length=400), nullable=False),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column("ended", sa.String(length=16), nullable=True),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ended_by", sa.String(length=64), nullable=True),
        sa.Column("ended_note", sa.Text(), nullable=False),
        sa.Column("reopened_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reopened_note", sa.Text(), nullable=False),
        sa.Column("lock", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["driver_id"],
            ["compliance_drivers.id"],
            name=op.f("fk_risk_exceptions_driver_id_compliance_drivers"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["item_id"],
            ["reference_items.id"],
            name=op.f("fk_risk_exceptions_item_id_reference_items"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["l3_id"],
            ["l3_use_cases.id"],
            name=op.f("fk_risk_exceptions_l3_id_l3_use_cases"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["system_id"],
            ["systems.id"],
            name=op.f("fk_risk_exceptions_system_id_systems"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["test_id"],
            ["test_cases.id"],
            name=op.f("fk_risk_exceptions_test_id_test_cases"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_risk_exceptions")),
        sa.UniqueConstraint("live_key", name=op.f("uq_risk_exceptions_live_key")),
        sa.UniqueConstraint("number", name=op.f("uq_risk_exceptions_number")),
    )
    op.create_index(
        op.f("ix_risk_exceptions_driver_id"), "risk_exceptions", ["driver_id"], unique=False
    )
    op.create_index(
        op.f("ix_risk_exceptions_item_id"), "risk_exceptions", ["item_id"], unique=False
    )
    op.create_index(op.f("ix_risk_exceptions_kind"), "risk_exceptions", ["kind"], unique=False)
    op.create_index(op.f("ix_risk_exceptions_l3_id"), "risk_exceptions", ["l3_id"], unique=False)
    op.create_index(
        op.f("ix_risk_exceptions_system_id"), "risk_exceptions", ["system_id"], unique=False
    )
    op.create_index(
        op.f("ix_risk_exceptions_test_id"), "risk_exceptions", ["test_id"], unique=False
    )
    op.create_table(
        "risk_exception_events",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("exception_id", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("text", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(
            ["exception_id"],
            ["risk_exceptions.id"],
            name=op.f("fk_risk_exception_events_exception_id_risk_exceptions"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_risk_exception_events")),
    )
    op.create_index(
        op.f("ix_risk_exception_events_exception_id"),
        "risk_exception_events",
        ["exception_id"],
        unique=False,
    )
    op.create_table(
        "risk_exception_versions",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("exception_id", sa.Integer(), nullable=False),
        sa.Column("number", sa.Integer(), nullable=True),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("origin", sa.String(length=16), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("controls", sa.Text(), nullable=False),
        sa.Column("fix_plan", sa.Text(), nullable=False),
        sa.Column("fix_by", sa.Date(), nullable=True),
        sa.Column("residual_risk", sa.Integer(), nullable=True),
        sa.Column("owner_id", sa.Integer(), nullable=True),
        sa.Column("owner_name", sa.String(length=255), nullable=False),
        sa.Column("owner_department", sa.String(length=255), nullable=False),
        sa.Column("owner_email", sa.String(length=254), nullable=True),
        sa.Column("months", sa.Integer(), nullable=True),
        sa.Column("end_date", sa.Date(), nullable=False),
        sa.Column("gap", sa.JSON(), nullable=False),
        sa.Column("base", sa.JSON(), nullable=False),
        sa.Column("requested_by", sa.String(length=64), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("returned_note", sa.Text(), nullable=False),
        sa.Column("returned_by", sa.String(length=64), nullable=True),
        sa.Column("returned_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approved_by", sa.String(length=64), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("start_date", sa.Date(), nullable=True),
        sa.Column("ended_on", sa.Date(), nullable=True),
        sa.Column("expiry_logged", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(
            ["exception_id"],
            ["risk_exceptions.id"],
            name=op.f("fk_risk_exception_versions_exception_id_risk_exceptions"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["risk_owners.id"],
            name=op.f("fk_risk_exception_versions_owner_id_risk_owners"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_risk_exception_versions")),
    )
    op.create_index(
        op.f("ix_risk_exception_versions_exception_id"),
        "risk_exception_versions",
        ["exception_id"],
        unique=False,
    )
    op.create_table(
        "risk_exception_proofs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("version_id", sa.Integer(), nullable=False),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("content_type", sa.String(length=100), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("data", sa.LargeBinary(), nullable=False),
        sa.Column("uploaded_by", sa.String(length=64), nullable=False),
        sa.Column("uploaded_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["version_id"],
            ["risk_exception_versions.id"],
            name=op.f("fk_risk_exception_proofs_version_id_risk_exception_versions"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_risk_exception_proofs")),
        sa.UniqueConstraint("version_id", name=op.f("uq_risk_exception_proofs_version_id")),
    )


def downgrade() -> None:
    op.drop_table("risk_exception_proofs")
    op.drop_index(
        op.f("ix_risk_exception_versions_exception_id"), table_name="risk_exception_versions"
    )
    op.drop_table("risk_exception_versions")
    op.drop_index(op.f("ix_risk_exception_events_exception_id"), table_name="risk_exception_events")
    op.drop_table("risk_exception_events")
    op.drop_index(op.f("ix_risk_exceptions_test_id"), table_name="risk_exceptions")
    op.drop_index(op.f("ix_risk_exceptions_system_id"), table_name="risk_exceptions")
    op.drop_index(op.f("ix_risk_exceptions_l3_id"), table_name="risk_exceptions")
    op.drop_index(op.f("ix_risk_exceptions_kind"), table_name="risk_exceptions")
    op.drop_index(op.f("ix_risk_exceptions_item_id"), table_name="risk_exceptions")
    op.drop_index(op.f("ix_risk_exceptions_driver_id"), table_name="risk_exceptions")
    op.drop_table("risk_exceptions")
    op.drop_table("risk_owner_defaults")
    op.drop_table("risk_owners")
