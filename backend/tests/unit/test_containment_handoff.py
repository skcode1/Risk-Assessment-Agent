"""
Unit tests for the V1 containment queued-acknowledgment contract and enforcement isolation.

Verifies that:
1. `V1ContainmentActionResponse` strictly enforces `status == "QUEUED_FOR_CONTAINMENT"`,
   `enforcement_executed is False`, `execution_mode == "ASYNC_HANDOFF_ONLY"`, and `extra="forbid"`.
2. `to_v1_containment_response` normalizes timestamps and rejects invalid payloads.
3. `AssessmentRepository.queue_containment_handoff` records `QUEUED_FOR_CONTAINMENT` state
   and an immutable `CONTAINMENT_HANDOFF_QUEUED` audit entry without executing any
   synchronous network/HTTP/subprocess/enforcement connector calls.
"""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.api.v1.adapters import V1AdapterValidationError, to_v1_containment_response
from app.api.v1.schemas import V1ContainmentActionResponse
from app.db.models.assessment import RiskAssessmentModel
from app.db.models.audit import AuditLogModel
from app.db.repositories.assessment_repository import AssessmentRepository
from app.domain.models.enums import RiskCategory


class _FakeScalarSeq:
    def __init__(self, row: Any | None) -> None:
        self._row = row

    def first(self) -> Any | None:
        return self._row


class _FakeResult:
    def __init__(self, row: Any | None) -> None:
        self._row = row

    def scalars(self) -> _FakeScalarSeq:
        return _FakeScalarSeq(self._row)


class _RecordingAsyncSession:
    def __init__(self, assessment: RiskAssessmentModel | None) -> None:
        self.assessment = assessment
        self.added: list[Any] = []
        self.flushed = False

    async def execute(self, statement: Any) -> _FakeResult:
        return _FakeResult(self.assessment)

    def add(self, obj: Any) -> None:
        self.added.append(obj)

    async def flush(self) -> None:
        self.flushed = True


def _sample_assessment(tenant_id: str = "tenant_alpha") -> RiskAssessmentModel:
    return RiskAssessmentModel(
        assessment_id=uuid4(),
        tenant_id=tenant_id,
        detection_event_id=uuid4(),
        policy_id=uuid4(),
        correlation_id=uuid4(),
        source_ip="10.0.0.50",
        risk_score=Decimal("87.5"),
        rating=RiskCategory.CRITICAL,
        behavior_score=Decimal("90.0"),
        frequency_score=Decimal("85.0"),
        sensitivity_score=Decimal("90.0"),
        history_score=Decimal("80.0"),
        components_snapshot={},
        applied_policy_snapshot={"version": "risk-policy-2026-01"},
    )


class TestV1ContainmentResponseContract:
    """Validates strict queued-acknowledgment schema invariants."""

    def test_valid_queued_acknowledgment_defaults_and_utc_normalization(self) -> None:
        plus_two = timezone(timedelta(hours=2))
        local_ts = datetime(2026, 12, 7, 12, 0, 0, tzinfo=plus_two)
        queue_id = uuid4()
        assessment_id = uuid4()

        model = V1ContainmentActionResponse(
            assessment_id=assessment_id,
            tenant_id="tenant_alpha",
            queue_reference_id=queue_id,
            action_type="ISOLATE_HOST",
            queued_at=local_ts,
            message=(
                "Containment handoff request has been queued for downstream SOAR "
                "orchestration; no enforcement was executed in V1."
            ),
        )

        assert model.status == "QUEUED_FOR_CONTAINMENT"
        assert model.enforcement_executed is False
        assert model.execution_mode == "ASYNC_HANDOFF_ONLY"
        assert model.queued_at.tzinfo == UTC
        assert model.queued_at.hour == 10

    @pytest.mark.parametrize(
        "field_name,bad_value",
        [
            ("status", "CONTAINED"),
            ("status", "EXECUTED"),
            ("status", "QUEUED"),
            ("enforcement_executed", True),
            ("execution_mode", "SYNC"),
            ("execution_mode", "DIRECT_ENFORCEMENT"),
        ],
    )
    def test_rejects_executed_or_non_queued_semantics(
        self, field_name: str, bad_value: Any
    ) -> None:
        kwargs: dict[str, Any] = {
            "assessment_id": uuid4(),
            "tenant_id": "tenant_alpha",
            "queue_reference_id": uuid4(),
            "action_type": "ISOLATE_HOST",
            "queued_at": datetime.now(UTC),
            "message": "Queued for downstream orchestration; not executed.",
        }
        kwargs[field_name] = bad_value
        with pytest.raises(ValidationError):
            V1ContainmentActionResponse(**kwargs)

    def test_forbids_extra_fields(self) -> None:
        with pytest.raises(ValidationError):
            V1ContainmentActionResponse(
                assessment_id=uuid4(),
                tenant_id="tenant_alpha",
                queue_reference_id=uuid4(),
                action_type="BLOCK_IP",
                queued_at=datetime.now(UTC),
                message="Queued for downstream orchestration; not executed.",
                executed=True,  # type: ignore[call-arg]
            )

    def test_adapter_maps_handoff_and_rejects_invalid_timestamp(self) -> None:
        assessment_id = uuid4()
        queue_id = uuid4()
        response = to_v1_containment_response(
            {
                "assessment_id": assessment_id,
                "tenant_id": "tenant_alpha",
                "queue_reference_id": queue_id,
                "action_type": "REVOKE_SESSION",
                "queued_at": datetime.now(UTC).isoformat(),
            }
        )
        assert response.status == "QUEUED_FOR_CONTAINMENT"
        assert response.enforcement_executed is False
        assert response.execution_mode == "ASYNC_HANDOFF_ONLY"
        assert "queued" in response.message.lower()
        assert "no enforcement" in response.message.lower()

        with pytest.raises(V1AdapterValidationError):
            to_v1_containment_response(
                {
                    "assessment_id": assessment_id,
                    "tenant_id": "tenant_alpha",
                    "queue_reference_id": queue_id,
                    "action_type": "REVOKE_SESSION",
                    "queued_at": None,
                }
            )


class TestContainmentHandoffRepositoryIsolation:
    """Verifies persistence, immutable audit logging, and zero side-effect execution."""

    @pytest.mark.asyncio
    async def test_queue_handoff_persists_queued_state_with_zero_enforcement_calls(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import httpx

        def _forbid_network(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("Synchronous enforcement/network call is forbidden!")

        monkeypatch.setattr(httpx.AsyncClient, "post", _forbid_network)
        monkeypatch.setattr(httpx.AsyncClient, "request", _forbid_network)
        monkeypatch.setattr(httpx, "post", _forbid_network)
        monkeypatch.setattr(subprocess, "run", _forbid_network)
        monkeypatch.setattr(subprocess, "Popen", _forbid_network)

        record = _sample_assessment(tenant_id="tenant_alpha")
        session = _RecordingAsyncSession(record)
        repo = AssessmentRepository(session)  # type: ignore[arg-type]

        handoff = await repo.queue_containment_handoff(
            record.assessment_id,
            "tenant_alpha",
            action="ISOLATE_HOST",
            actor="sec-admin-1",
            target_host="srv-db-prod-01.corp.internal",
            reason="High-confidence credential dumping alert requires SOC SOAR triage.",
            ticket_reference="INC-2026-8841",
        )

        assert handoff is not None
        assert handoff["status"] == "QUEUED_FOR_CONTAINMENT"
        assert handoff["enforcement_executed"] is False
        assert handoff["execution_mode"] == "ASYNC_HANDOFF_ONLY"
        assert handoff["action_type"] == "ISOLATE_HOST"
        assert handoff["queue_reference_id"] == record.containment_queue_reference_id

        # Persisted assessment carries queued handoff state only
        assert record.containment_status == "QUEUED_FOR_CONTAINMENT"
        assert record.containment_action_type == "ISOLATE_HOST"
        assert (
            record.containment_justification
            == "High-confidence credential dumping alert requires SOC SOAR triage."
        )
        assert record.containment_requested_by == "sec-admin-1"
        assert record.containment_queued_at is not None
        assert session.flushed is True

        # Immutable audit trail explicitly marks ASYNC_HANDOFF_ONLY and enforcement_executed=False
        audit_entries = [o for o in session.added if isinstance(o, AuditLogModel)]
        assert len(audit_entries) == 1
        audit = audit_entries[0]
        assert audit.action == "CONTAINMENT_HANDOFF_QUEUED"
        assert audit.tenant_id == "tenant_alpha"
        assert audit.before_snapshot == {"containment_status": None}
        assert audit.after_snapshot["containment_status"] == "QUEUED_FOR_CONTAINMENT"
        assert audit.after_snapshot["enforcement_executed"] is False
        assert audit.after_snapshot["execution_mode"] == "ASYNC_HANDOFF_ONLY"
        assert audit.details["enforcement_executed"] is False
        assert audit.details["execution_mode"] == "ASYNC_HANDOFF_ONLY"
        assert audit.details["queue_reference_id"] == str(handoff["queue_reference_id"])
