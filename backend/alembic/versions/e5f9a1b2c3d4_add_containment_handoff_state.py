"""Add asynchronous containment handoff state columns to risk_assessments

Revision ID: e5f9a1b2c3d4
Revises: d4e8f9a12b34
Create Date: 2026-12-07 10:20:00.000000+00:00

"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID as PGUUID

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "e5f9a1b2c3d4"
down_revision: str | None = "d4e8f9a12b34"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "risk_assessments",
        sa.Column("containment_status", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "risk_assessments",
        sa.Column(
            "containment_queue_reference_id",
            PGUUID(as_uuid=True),
            nullable=True,
        ),
    )
    op.add_column(
        "risk_assessments",
        sa.Column("containment_action_type", sa.String(length=128), nullable=True),
    )
    op.add_column(
        "risk_assessments",
        sa.Column("containment_justification", sa.Text(), nullable=True),
    )
    op.add_column(
        "risk_assessments",
        sa.Column("containment_requested_by", sa.String(length=128), nullable=True),
    )
    op.add_column(
        "risk_assessments",
        sa.Column("containment_queued_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_risk_assessments_containment_status",
        "risk_assessments",
        ["containment_status"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_risk_assessments_containment_status", table_name="risk_assessments"
    )
    op.drop_column("risk_assessments", "containment_queued_at")
    op.drop_column("risk_assessments", "containment_requested_by")
    op.drop_column("risk_assessments", "containment_justification")
    op.drop_column("risk_assessments", "containment_action_type")
    op.drop_column("risk_assessments", "containment_queue_reference_id")
    op.drop_column("risk_assessments", "containment_status")
