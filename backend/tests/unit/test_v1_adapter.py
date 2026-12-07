"""
Unit tests for the explicit V1 Schema Adapter (`app.api.v1.adapters`).

Covers:
1. Valid round-trip mapping: V1 detection + investigation -> domain models ->
   DeterministicRiskScoringKernel -> V1RiskAssessmentResponse.
2. Confidence unit governance: [0.0, 1.0] boundary acceptance, explicit
   `confidence_unit="percentage"` conversion, and rejection of ambiguous
   percentage-like values (> 1.0 without discriminator), out-of-range numbers,
   non-finite floats (NaN, Inf, -Inf), booleans, strings, and None.
3. Strict schema enforcement (`extra="forbid"`), missing identifiers, unmapped
   enums, and zero synthetic default injection on investigation telemetry.
4. Outbound V1 response contract verification and zero leakage of internal
   domain or ORM attributes.
"""

from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.api.v1.adapters import (
    V1AdapterValidationError,
    V1RiskAssessmentRequest,
    V1RiskAssessmentResponse,
    normalize_confidence,
    to_domain_detection,
    to_domain_investigation,
    to_v1_risk_response,
)
from app.domain.engine.kernel import DeterministicRiskScoringKernel
from app.domain.models.assessment import RiskAssessment
from app.domain.models.detection import DetectionEvent
from app.domain.models.enums import (
    DetectionSeverity,
    DetectionSourceType,
    EndpointClass,
    RiskCategory,
)
from app.domain.models.investigation import InvestigationResult
from app.domain.models.policy import RiskPolicy


def _build_valid_v1_payload(
    *,
    confidence: Any = 0.9,
    confidence_unit: str | None = None,
) -> dict[str, Any]:
    event_id = str(uuid4())
    correlation_id = str(uuid4())
    metrics: dict[str, Any] = {
        "confidence": confidence,
        "fidelity": 1.0,
        "rule_accuracy_hint": 95.0,
    }
    if confidence_unit is not None:
        metrics["confidence_unit"] = confidence_unit

    return {
        "detection_event": {
            "event_id": event_id,
            "correlation_id": correlation_id,
            "source_type": DetectionSourceType.EDR.value,
            "severity": DetectionSeverity.HIGH.value,
            "metrics": metrics,
            "context": {
                "rule_id": "RULE-UNIT-001",
                "rule_name": "Credential Dumping Activity",
                "source_ip": "1.2.3.4",
                "hostname": "srv-db-01",
                "username": "svc_app",
            },
        },
        "investigation_result": {
            "detection_event_id": event_id,
            "correlation_id": correlation_id,
            "telemetry": {
                "event_frequency": 17,
                "endpoints_touched": 4,
                "endpoint_class": EndpointClass.DATABASE_SERVER.value,
                "historical_incident_count": 3,
                "severity_hint": 80.0,
            },
            "touched_endpoints_detail": [
                {
                    "endpoint_id": "SRV-DB-PROD-01",
                    "endpoint_class": EndpointClass.DATABASE_SERVER.value,
                    "ip_address": "10.0.1.20",
                    "is_compromised": False,
                }
            ],
            "mitre_attack_techniques": ["T1003.001"],
            "evidence_summary": {"corroborated": True},
        },
    }


class TestConfidenceNormalizationGovernance:
    """Verify unit-governed confidence validation and edge-case rejection."""

    @pytest.mark.parametrize("valid_val", [0.0, 0.5, 1.0, 0, 1, 0.1234])
    def test_accepts_valid_ratio_boundaries(self, valid_val: float) -> None:
        normalized = normalize_confidence(valid_val)
        assert isinstance(normalized, float)
        assert normalized == float(valid_val)
        assert 0.0 <= normalized <= 1.0

    def test_accepts_explicit_percentage_discriminator(self) -> None:
        assert normalize_confidence(85.0, confidence_unit="percentage") == 0.85
        assert normalize_confidence(57.0, confidence_unit="percentage") == 0.57
        assert normalize_confidence(100.0, confidence_unit="percentage") == 1.0
        assert normalize_confidence(0.0, confidence_unit="percentage") == 0.0

    @pytest.mark.parametrize(
        "invalid_val",
        [-0.01, -1.0, 1.0001, 85.0, 100.0, 150.0],
    )
    def test_rejects_out_of_range_and_ambiguous_percentages(
        self, invalid_val: float
    ) -> None:
        with pytest.raises(V1AdapterValidationError) as exc_info:
            normalize_confidence(invalid_val)
        assert exc_info.value.status_code == 422
        assert exc_info.value.field == "confidence"

    @pytest.mark.parametrize("invalid_pct", [-0.01, -1.0, 100.01, 150.0])
    def test_rejects_out_of_range_percentage_unit(self, invalid_pct: float) -> None:
        with pytest.raises(V1AdapterValidationError):
            normalize_confidence(invalid_pct, confidence_unit="percentage")

    @pytest.mark.parametrize(
        "bad_val",
        [
            float("nan"),
            float("inf"),
            float("-inf"),
            True,
            False,
            "high",
            "0.85",
            None,
        ],
    )
    def test_rejects_non_finite_booleans_strings_and_none(self, bad_val: Any) -> None:
        with pytest.raises(V1AdapterValidationError):
            normalize_confidence(bad_val)

    def test_rejects_unknown_confidence_unit(self) -> None:
        with pytest.raises(V1AdapterValidationError):
            normalize_confidence(0.8, confidence_unit="basis_points")  # type: ignore[arg-type]


class TestInboundAdapters:
    """Verify V1 detection and investigation inbound mapping and strict rejection."""

    def test_round_trip_valid_v1_payload_through_kernel(self) -> None:
        payload = _build_valid_v1_payload(confidence=0.9)
        v1_req = V1RiskAssessmentRequest.model_validate(payload)

        detection = to_domain_detection(v1_req.detection_event)
        investigation = to_domain_investigation(
            v1_req.investigation_result,
            expected_detection_event_id=detection.event_id,
            expected_correlation_id=detection.correlation_id,
        )

        assert isinstance(detection, DetectionEvent)
        assert isinstance(investigation, InvestigationResult)
        assert detection.metrics.confidence == Decimal("0.9000")
        assert detection.metrics.fidelity == Decimal("1.00")
        assert detection.metrics.rule_accuracy_hint == Decimal("95.0")
        assert detection.context.source_ip == "1.2.3.4"
        assert investigation.telemetry.event_frequency == 17
        assert investigation.telemetry.endpoints_touched == 4
        assert investigation.telemetry.endpoint_class == EndpointClass.DATABASE_SERVER
        assert investigation.telemetry.historical_incident_count == 3
        assert len(investigation.touched_endpoints) == 1
        assert investigation.touched_endpoints[0].ip_address == "10.0.1.20"
        assert investigation.touched_endpoints[0].is_compromised is False
        assert investigation.mitre_attack_techniques == ["T1003.001"]

        policy = RiskPolicy.create_spec_default(version="risk-policy-2026-01")
        kernel = DeterministicRiskScoringKernel()
        assessment = kernel.evaluate(
            detection=detection,
            investigation=investigation,
            policy=policy,
            runtime_parameters={
                "behavior": {"apply_severity_hint_blend": False},
                "frequency": {"curve_type": "linear"},
                "sensitivity": {
                    "apply_lateral_spread_boost": False,
                    "compromise_multiplier": 1.0,
                },
            },
        )
        assert isinstance(assessment, RiskAssessment)
        assert assessment.risk_score == Decimal("83.5")
        assert assessment.rating == RiskCategory.HIGH

        v1_resp = to_v1_risk_response(assessment, created_at=datetime.now(UTC))
        assert isinstance(v1_resp, V1RiskAssessmentResponse)
        dumped = v1_resp.model_dump(mode="json")

        assert set(dumped.keys()) == {
            "assessment_id",
            "correlation_id",
            "detection_id",
            "investigation_id",
            "policy_id",
            "source_ip",
            "risk_score",
            "rating",
            "components",
            "applied_policy",
            "created_at",
        }
        assert dumped["risk_score"] == 83.5
        assert dumped["rating"] == "HIGH"
        assert dumped["components"] == {
            "behavior": 90.0,
            "frequency": 85.0,
            "sensitivity": 80.0,
            "history": 60.0,
        }
        assert dumped["applied_policy"]["version"] == "risk-policy-2026-01"
        for forbidden_internal_key in (
            "status",
            "explanation_id",
            "evidence_keys",
            "computed_at",
            "detection_event_id",
            "components_snapshot",
            "applied_policy_snapshot",
            "override_score",
        ):
            assert forbidden_internal_key not in dumped

    def test_percentage_unit_matches_canonical_score(self) -> None:
        payload = _build_valid_v1_payload(confidence=90.0, confidence_unit="percentage")
        v1_req = V1RiskAssessmentRequest.model_validate(payload)
        detection = to_domain_detection(v1_req.detection_event)
        assert detection.metrics.confidence == Decimal("0.9000")

    def test_rejects_unknown_fields_with_extra_forbid(self) -> None:
        payload = _build_valid_v1_payload(confidence=0.9)
        payload["detection_event"]["unexpected_field"] = "leak"

        with pytest.raises(ValidationError):
            V1RiskAssessmentRequest.model_validate(payload)

        with pytest.raises(V1AdapterValidationError):
            to_domain_detection(payload["detection_event"])

    def test_rejects_missing_required_investigation_fields_without_synthetic_defaults(
        self,
    ) -> None:
        payload = _build_valid_v1_payload(confidence=0.9)
        del payload["investigation_result"]["telemetry"]["endpoint_class"]

        with pytest.raises(V1AdapterValidationError):
            to_domain_investigation(payload["investigation_result"])

    def test_rejects_unmapped_enum_value(self) -> None:
        payload = _build_valid_v1_payload(confidence=0.9)
        payload["detection_event"]["source_type"] = "INVALID_SENSOR"

        with pytest.raises(V1AdapterValidationError):
            to_domain_detection(payload["detection_event"])

    def test_rejects_investigation_finding_confidence_ambiguity(self) -> None:
        payload = _build_valid_v1_payload(confidence=0.9)
        payload["investigation_result"]["evidence_summary"] = {"confidence": 85.0}

        with pytest.raises(V1AdapterValidationError) as exc_info:
            to_domain_investigation(payload["investigation_result"])
        assert (
            exc_info.value.field == "investigation_result.evidence_summary.confidence"
        )

    def test_rejects_mismatched_correlation_id(self) -> None:
        payload = _build_valid_v1_payload(confidence=0.9)
        detection = to_domain_detection(payload["detection_event"])
        payload["investigation_result"]["correlation_id"] = str(uuid4())

        with pytest.raises(V1AdapterValidationError) as exc_info:
            to_domain_investigation(
                payload["investigation_result"],
                expected_correlation_id=detection.correlation_id,
            )
        assert exc_info.value.field == "investigation_result.correlation_id"

    def test_rejects_bool_in_telemetry_counters(self) -> None:
        payload = _build_valid_v1_payload(confidence=0.9)
        payload["investigation_result"]["telemetry"]["event_frequency"] = True

        with pytest.raises(V1AdapterValidationError):
            to_domain_investigation(payload["investigation_result"])

    def test_rejects_fidelity_out_of_range(self) -> None:
        payload = _build_valid_v1_payload(confidence=0.9)
        payload["detection_event"]["metrics"]["fidelity"] = 1.2

        with pytest.raises(V1AdapterValidationError):
            to_domain_detection(payload["detection_event"])
