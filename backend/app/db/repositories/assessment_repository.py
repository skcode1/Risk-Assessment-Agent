"""
Tenant-Scoped Repository for Risk Assessments, Overrides, and Containment Handoffs.

Every SELECT, UPDATE, and audit insertion enforces `tenant_id == caller_tenant_id`
at the SQL predicate level to prevent cross-tenant data leakage or ID enumeration.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.assessment import RiskAssessmentModel
from app.db.models.audit import AuditLogModel
from app.domain.models.enums import RiskCategory

logger = logging.getLogger(__name__)


def _require_tenant_id(tenant_id: str) -> str:
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("Mandatory tenant_id must be a non-empty string.")
    return tenant_id.strip()


class AssessmentRepository:
    """Authoritative tenant-isolated repository for `RiskAssessmentModel`."""

    def __init__(self, db_session: AsyncSession) -> None:
        self.db = db_session

    async def get_assessment(
        self, assessment_id: UUID, tenant_id: str
    ) -> RiskAssessmentModel | None:
        """Fetch a single risk assessment strictly scoped to `tenant_id`."""
        scoped_tenant = _require_tenant_id(tenant_id)
        stmt = select(RiskAssessmentModel).where(
            RiskAssessmentModel.assessment_id == assessment_id,
            RiskAssessmentModel.tenant_id == scoped_tenant,
        )
        result = await self.db.execute(stmt)
        return result.scalars().first()

    async def list_assessments(
        self,
        tenant_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[RiskAssessmentModel]:
        """List recent risk assessments strictly scoped to `tenant_id`."""
        scoped_tenant = _require_tenant_id(tenant_id)
        stmt = (
            select(RiskAssessmentModel)
            .where(RiskAssessmentModel.tenant_id == scoped_tenant)
            .order_by(RiskAssessmentModel.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        result = await self.db.execute(stmt)
        return list(result.scalars().all())

    async def override_assessment(
        self,
        assessment_id: UUID,
        tenant_id: str,
        *,
        override_score: Decimal,
        override_rating: RiskCategory,
        justification: str,
        actor: str,
        ticket_reference: str | None = None,
    ) -> RiskAssessmentModel | None:
        """
        Apply an analyst score override strictly within `tenant_id`.
        Returns None if the assessment does not exist within `tenant_id`.
        """
        scoped_tenant = _require_tenant_id(tenant_id)
        record = await self.get_assessment(assessment_id, scoped_tenant)
        if record is None:
            return None

        quantized_override = Decimal(str(override_score)).quantize(Decimal("0.1"))
        if not (Decimal("0.0") <= quantized_override <= Decimal("100.0")):
            raise ValueError(
                "Override risk score must fall strictly within [0.0, 100.0]."
            )

        now = datetime.now(UTC)
        audit_log = AuditLogModel(
            tenant_id=scoped_tenant,
            assessment_id=record.assessment_id,
            action="ANALYST_SCORE_OVERRIDE",
            actor=actor,
            before_snapshot={
                "risk_score": float(record.risk_score),
                "rating": record.rating.value,
            },
            after_snapshot={
                "override_score": float(quantized_override),
                "override_rating": override_rating.value,
            },
            details={
                "previous_score": str(record.risk_score),
                "previous_rating": record.rating.value,
                "override_score": str(quantized_override),
                "override_rating": override_rating.value,
                "justification": justification,
                "ticket_reference": ticket_reference,
            },
            timestamp=now,
        )
        self.db.add(audit_log)

        record.override_score = quantized_override
        record.override_rating = override_rating
        record.override_justification = justification
        record.overridden_by = actor
        record.overridden_at = now

        await self.db.flush()
        await self.db.refresh(record)
        return record

    async def trigger_containment(
        self,
        assessment_id: UUID,
        tenant_id: str,
        *,
        action: str,
        actor: str,
        target_host: str | None = None,
        reason: str | None = None,
        ticket_reference: str | None = None,
    ) -> dict[str, Any] | None:
        """
        Queue a containment handoff strictly for an assessment owned by `tenant_id`.
        Returns None if the assessment does not exist within `tenant_id`.
        """
        scoped_tenant = _require_tenant_id(tenant_id)
        record = await self.get_assessment(assessment_id, scoped_tenant)
        if record is None:
            return None

        audit_log = AuditLogModel(
            tenant_id=scoped_tenant,
            assessment_id=record.assessment_id,
            action="CONTAINMENT_ACTION_QUEUED",
            actor=actor,
            details={
                "action": action,
                "target_host": target_host,
                "reason": reason,
                "ticket_reference": ticket_reference,
            },
            timestamp=datetime.now(UTC),
        )
        self.db.add(audit_log)
        await self.db.flush()

        return {
            "assessment_id": str(record.assessment_id),
            "action": action,
            "status": "QUEUED",
            "initiated_by": actor,
        }
