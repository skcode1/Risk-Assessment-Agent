"""
SQLAlchemy 2.0 ORM Model for Durable PostgreSQL Idempotency Records.

Guarantees strictly-once exactly-one persistence semantics across distributed
workers and eliminates the Redis/PostgreSQL dual-write failure window by
committing idempotency records inside the exact same ACID transaction as the
created business entities.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import DateTime, Index, Integer, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class IdempotencyRecordModel(Base):
    """Durable transaction-bound idempotency ledger record."""

    __tablename__ = "idempotency_records"

    id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        nullable=False,
    )

    tenant_id: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
        index=True,
    )

    caller_scope_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    idempotency_key: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
    )

    endpoint: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
    )

    payload_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    resource_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        nullable=False,
    )

    status_code: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    response_body: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC) + timedelta(hours=24),
        index=True,
    )

    __table_args__ = (
        UniqueConstraint(
            "caller_scope_hash",
            "endpoint",
            "idempotency_key",
            name="uq_idempotency_caller_endpoint_key",
        ),
        Index(
            "ix_idempotency_lookup",
            "caller_scope_hash",
            "endpoint",
            "idempotency_key",
        ),
    )
