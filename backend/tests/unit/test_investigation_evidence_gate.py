"""
Unit tests for the Mandatory Investigation Evidence Gate.

Verifies defense-in-depth across:
1. `to_domain_investigation` (V1 adapter boundary)
2. `ScoringInvariantVerifier.verify_inputs` & `verify_investigation_evidence`
3. `DeterministicRiskScoringKernel.evaluate`
4. `RiskOrchestrationService.assess_domain_risk` & `assess_risk`

Ensures missing, null, empty, or zero-event investigation evidence raises
explicit validation / `INSUFFICIENT_EVIDENCE` errors without fabricating
default endpoints (`DATABASE_SERVER` / `SRV-DB-PROD-01`), event counts (`1`),
or synthetic risk scores.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.api.v1.adapters import V1AdapterValidationError, to_domain_investigation
from app.core.exceptions import InsufficientEvidenceException
from app.domain.engine.invariants import (
    InvariantViolationError,
    ScoringInvariantVerifier,
)
from app.domain.engine.kernel import DeterministicRiskScoringKernel
from app.domain.models.detection import (
    DetectionContext,
    DetectionEvent,
    DetectionMetrics,
)
from app.domain.models.enums import (
    DetectionSeverity,
    DetectionSourceType,
    EndpointClass,
)
from app.domain.models.investigation import (
    InvestigationResult,
    InvestigationTelemetry,
    TouchedEndpoint,
)
from app.domain.models.policy import RiskPolicy
from app.schemas.assessment import AssessmentCreateRequest
from app.services.risk_service import RiskOrchestrationService


def _build_detection() -> DetectionEvent:
    return DetectionEvent(
        event_id=uuid4(),
        correlation_id=uuid4(),
        source_type=DetectionSourceType.EDR,
        severity=DetectionSeverity.HIGH,
        metrics=DetectionMetrics(confidence=Decimal("0.9")),
        context=DetectionContext(
            rule_id="RULE-GATE-001",
            rule_name="Evidence Gate Test Rule",
            source_ip="10.10.10.5",
        ),
    )


def _build_valid_investigation_payload(
    *,
    event_id: str | None = None,
    correlation_id: str | None = None,
) -> dict[str, Any]:
    return {
        "detection_event_id": event_id or str(uuid4()),
        "correlation_id": correlation_id or str(uuid4()),
        "telemetry": {
            "event_frequency": 5,
            "endpoints_touched": 1,
            "endpoint_class": EndpointClass.WORKSTATION.value,
            "historical_incident_count": 0,
        },
        "touched_endpoints_detail": [
            {
                "endpoint_id": "WKS-FIN-042",
                "endpoint_class": EndpointClass.WORKSTATION.value,
                "ip_address": "10.10.10.42",
                "is_compromised": False,
            }
        ],
        "evidence_summary": {"process_tree": "cmd.exe -> powershell.exe"},
    }


def _build_valid_domain_investigation(detection: DetectionEvent) -> InvestigationResult:
    return InvestigationResult(
        detection_event_id=detection.event_id,
        correlation_id=detection.correlation_id,
        telemetry=InvestigationTelemetry(
            event_frequency=5,
            endpoints_touched=1,
            endpoint_class=EndpointClass.WORKSTATION,
            historical_incident_count=0,
        ),
        touched_endpoints=[
            TouchedEndpoint(
                endpoint_id="WKS-FIN-042",
                endpoint_class=EndpointClass.WORKSTATION,
                ip_address="10.10.10.42",
                is_compromised=False,
            )
        ],
        evidence_summary={"process_tree": "cmd.exe -> powershell.exe"},
    )


class TestAdapterInvestigationEvidenceGate:
    """Reject incomplete investigation payloads at `to_domain_investigation`."""

    def test_rejects_none_investigation(self) -> None:
        with pytest.raises(V1AdapterValidationError) as exc_info:
            to_domain_investigation(None)
        assert exc_info.value.status_code == 422
        assert exc_info.value.error_code == "INSUFFICIENT_EVIDENCE"

    def test_rejects_empty_touched_endpoints(self) -> None:
        payload = _build_valid_investigation_payload()
        payload["touched_endpoints_detail"] = []

        with pytest.raises(V1AdapterValidationError) as exc_info:
            to_domain_investigation(payload)
        assert exc_info.value.error_code == "INSUFFICIENT_EVIDENCE"
        assert "touched_endpoints_detail" in exc_info.value.field

    @pytest.mark.parametrize("bad_count", [0, -1])
    def test_rejects_non_positive_event_frequency(self, bad_count: int) -> None:
        payload = _build_valid_investigation_payload()
        payload["telemetry"]["event_frequency"] = bad_count

        with pytest.raises(V1AdapterValidationError) as exc_info:
            to_domain_investigation(payload)
        assert exc_info.value.error_code == "INSUFFICIENT_EVIDENCE"
        assert "event_frequency" in exc_info.value.field

    @pytest.mark.parametrize("empty_evidence", [{}, []])
    def test_rejects_empty_evidence_summary(self, empty_evidence: Any) -> None:
        payload = _build_valid_investigation_payload()
        payload["evidence_summary"] = empty_evidence

        with pytest.raises(V1AdapterValidationError) as exc_info:
            to_domain_investigation(payload)
        assert exc_info.value.error_code == "INSUFFICIENT_EVIDENCE"
        assert "evidence_summary" in exc_info.value.field

    def test_rejects_missing_endpoint_class_without_database_server_fallback(
        self,
    ) -> None:
        payload = _build_valid_investigation_payload()
        del payload["telemetry"]["endpoint_class"]

        with pytest.raises(V1AdapterValidationError) as exc_info:
            to_domain_investigation(payload)
        assert exc_info.value.error_code == "INSUFFICIENT_EVIDENCE"
        assert "endpoint_class" in exc_info.value.field

        payload2 = _build_valid_investigation_payload()
        del payload2["touched_endpoints_detail"][0]["endpoint_class"]
        with pytest.raises(V1AdapterValidationError) as exc_info2:
            to_domain_investigation(payload2)
        assert exc_info2.value.error_code == "INSUFFICIENT_EVIDENCE"
        assert "endpoint_class" in exc_info2.value.field


class TestDomainVerifierAndKernelEvidenceGate:
    """Ensure `ScoringInvariantVerifier` and `DeterministicRiskScoringKernel` block incomplete evidence."""

    def test_rejects_none_investigation(self) -> None:
        detection = _build_detection()
        policy = RiskPolicy.create_spec_default()
        verifier = ScoringInvariantVerifier()
        kernel = DeterministicRiskScoringKernel()

        with pytest.raises(InvariantViolationError) as exc_info:
            verifier.verify_inputs(detection, None, policy)
        assert exc_info.value.rule_name == "INSUFFICIENT_EVIDENCE"

        with pytest.raises(InvariantViolationError) as k_exc:
            kernel.evaluate(detection, None, policy)  # type: ignore[arg-type]
        assert k_exc.value.rule_name == "INSUFFICIENT_EVIDENCE"

    def test_rejects_empty_touched_endpoints(self) -> None:
        detection = _build_detection()
        policy = RiskPolicy.create_spec_default()
        base = _build_valid_domain_investigation(detection)
        inv = InvestigationResult(
            detection_event_id=base.detection_event_id,
            correlation_id=base.correlation_id,
            telemetry=base.telemetry,
            touched_endpoints=[],
            evidence_summary=base.evidence_summary,
        )

        verifier = ScoringInvariantVerifier()
        kernel = DeterministicRiskScoringKernel()

        with pytest.raises(InvariantViolationError) as exc_info:
            verifier.verify_inputs(detection, inv, policy)
        assert exc_info.value.rule_name == "INSUFFICIENT_EVIDENCE"

        with pytest.raises(InvariantViolationError) as k_exc:
            kernel.evaluate(detection, inv, policy)
        assert k_exc.value.rule_name == "INSUFFICIENT_EVIDENCE"

    def test_rejects_zero_and_negative_event_count(self) -> None:
        detection = _build_detection()
        policy = RiskPolicy.create_spec_default()
        verifier = ScoringInvariantVerifier()
        kernel = DeterministicRiskScoringKernel()

        inv_zero = InvestigationResult(
            detection_event_id=detection.event_id,
            correlation_id=detection.correlation_id,
            telemetry=InvestigationTelemetry(
                event_frequency=0,
                endpoints_touched=1,
                endpoint_class=EndpointClass.WORKSTATION,
                historical_incident_count=0,
            ),
            touched_endpoints=[
                TouchedEndpoint(
                    endpoint_id="WKS-01",
                    endpoint_class=EndpointClass.WORKSTATION,
                )
            ],
            evidence_summary={"artifact": "sysmon"},
        )

        with pytest.raises(InvariantViolationError) as exc_info:
            verifier.verify_inputs(detection, inv_zero, policy)
        assert exc_info.value.rule_name == "INSUFFICIENT_EVIDENCE"

        with pytest.raises(InvariantViolationError) as k_exc:
            kernel.evaluate(detection, inv_zero, policy)
        assert k_exc.value.rule_name == "INSUFFICIENT_EVIDENCE"

        with pytest.raises(ValueError, match="non-negative"):
            InvestigationTelemetry(
                event_frequency=-1,
                endpoints_touched=1,
                endpoint_class=EndpointClass.WORKSTATION,
                historical_incident_count=0,
            )

    def test_rejects_empty_evidence_summary(self) -> None:
        detection = _build_detection()
        policy = RiskPolicy.create_spec_default()
        base = _build_valid_domain_investigation(detection)
        inv = InvestigationResult(
            detection_event_id=base.detection_event_id,
            correlation_id=base.correlation_id,
            telemetry=base.telemetry,
            touched_endpoints=base.touched_endpoints,
            evidence_summary={},
        )

        verifier = ScoringInvariantVerifier()
        kernel = DeterministicRiskScoringKernel()

        with pytest.raises(InvariantViolationError) as exc_info:
            verifier.verify_inputs(detection, inv, policy)
        assert exc_info.value.rule_name == "INSUFFICIENT_EVIDENCE"

        with pytest.raises(InvariantViolationError) as k_exc:
            kernel.evaluate(detection, inv, policy)
        assert k_exc.value.rule_name == "INSUFFICIENT_EVIDENCE"


@pytest.mark.asyncio
class TestRiskServiceEvidenceGate:
    """Verify `RiskOrchestrationService` halts before DB or kernel execution."""

    async def test_assess_domain_risk_halts_without_kernel_or_db_calls(self) -> None:
        mock_db = AsyncMock()
        mock_kernel = MagicMock(spec=DeterministicRiskScoringKernel)
        service = RiskOrchestrationService(
            db_session=mock_db,
            scoring_kernel=mock_kernel,
        )
        detection = _build_detection()

        with pytest.raises(InsufficientEvidenceException) as exc_info:
            await service.assess_domain_risk(
                detection=detection,
                investigation=None,
                tenant_id="tenant-test",
            )
        assert exc_info.value.status_code == 422
        assert exc_info.value.error_code == "INSUFFICIENT_EVIDENCE"
        mock_kernel.evaluate.assert_not_called()
        mock_db.execute.assert_not_called()
        mock_db.flush.assert_not_called()

    async def test_assess_risk_rejects_missing_investigation_result(self) -> None:
        mock_db = AsyncMock()
        mock_kernel = MagicMock(spec=DeterministicRiskScoringKernel)
        service = RiskOrchestrationService(
            db_session=mock_db,
            scoring_kernel=mock_kernel,
        )
        corr_id = uuid4()
        request = AssessmentCreateRequest(
            detection_event={
                "correlation_id": str(corr_id),
                "source_type": "EDR",
                "severity": "HIGH",
                "metrics": {"confidence": 0.9},
                "context": {
                    "rule_id": "RULE-01",
                    "rule_name": "Test Rule",
                    "source_ip": "10.0.0.5",
                },
            },
            investigation_result=None,
        )

        with pytest.raises(InsufficientEvidenceException) as exc_info:
            await service.assess_risk(request=request, tenant_id="tenant-test")
        assert exc_info.value.status_code == 422
        assert exc_info.value.error_code == "INSUFFICIENT_EVIDENCE"
        mock_kernel.evaluate.assert_not_called()
        mock_db.flush.assert_not_called()
