"""add_tenant_id_isolation

Revision ID: d4e8f9a12b34
Revises: 23f62d8edcae
Create Date: 2026-12-07 10:05:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "d4e8f9a12b34"
down_revision: str | None = "23f62d8edcae"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add indexed tenant_id isolation columns across persisted risk assessment tables."""
    for table_name, composite_idx, time_col in (
        ("detections", "ix_detections_tenant_detected_at", "detected_at"),
        ("investigations", "ix_investigations_tenant_created_at", "created_at"),
        ("risk_assessments", "ix_risk_assessments_tenant_created_at", "created_at"),
        ("audit_logs", "ix_audit_logs_tenant_created_at", "created_at"),
    ):
        op.add_column(
            table_name,
            sa.Column(
                "tenant_id",
                sa.String(length=128),
                nullable=False,
                server_default="tenant-default",
            ),
        )
        op.alter_column(table_name, "tenant_id", server_default=None)
        op.create_index(f"ix_{table_name}_tenant_id", table_name, ["tenant_id"])
        op.create_index(composite_idx, table_name, ["tenant_id", time_col])

    # Policies allow nullable tenant_id for global baseline policies
    op.add_column(
        "policies",
        sa.Column("tenant_id", sa.String(length=128), nullable=True),
    )
    op.create_index("ix_policies_tenant_id", "policies", ["tenant_id"])
    op.create_index(
        "ix_policies_tenant_active", "policies", ["tenant_id", "is_active"]
    )


def downgrade() -> None:
    """Remove tenant_id columns and indexes."""
    op.drop_index("ix_policies_tenant_active", table_name="policies")
    op.drop_index("ix_policies_tenant_id", table_name="policies")
    op.drop_column("policies", "tenant_id")

    for table_name, composite_idx in (
        ("audit_logs", "ix_audit_logs_tenant_created_at"),
        ("risk_assessments", "ix_risk_assessments_tenant_created_at"),
        ("investigations", "ix_investigations_tenant_created_at"),
        ("detections", "ix_detections_tenant_detected_at"),
    ):
        op.drop_index(composite_idx, table_name=table_name)
        op.drop_index(f"ix_{table_name}_tenant_id", table_name=table_name)
        op.drop_column(table_name, "tenant_id")
