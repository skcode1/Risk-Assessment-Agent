"""
Explicit Bidirectional Schema Adapter for the V1 Risk Assessment API.

Enforces strict boundary governance between external V1 Pydantic schemas and
internal immutable domain entities:

1. Confidence Unit Governance:
   - Canonical internal scale: normalized unit interval [0.0, 1.0] (float).
   - Default V1 behavior (confidence_unit omitted or 'ratio'): rejects any
     confidence < 0.0 or > 1.0 (including percentage-like values such as 85.0
     or 100.0) with V1AdapterValidationError (HTTP 422) so decimal vs.
     percentage ambiguity is never guessed silently.
   - Explicit percentage discriminator (confidence_unit='percentage'): requires
     0.0 <= confidence <= 100.0 and converts deterministically via
     Decimal division (confidence / 100.0) to [0.0, 1.0] without float drift.
   - Unconditional edge-case rejection: None, booleans (True/False), strings,
     NaN, Inf, and -Inf are always rejected.

2. Inbound Mappings:
   - V1DetectionEvent -> DetectionEvent / DetectionMetrics / DetectionContext
   - V1InvestigationResult -> InvestigationResult / InvestigationTelemetry / TouchedEndpoint

3. Outbound Mapping:
   - RiskAssessment -> V1RiskAssessmentResponse (1-decimal ROUND_HALF_UP scores,
     sanitized policy summary, zero leakage of internal domain/ORM attributes).
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import ValidationError

from app.api.v1.schemas import (
    V1AppliedPolicySummary,
    V1ContainmentActionRequest,
    V1ContainmentActionResponse,
    V1DetectionContext,
    V1DetectionEvent,
    V1DetectionMetrics,
    V1InvestigationResult,
    V1InvestigationTelemetry,
    V1RiskAssessmentOverrideRequest,
    V1RiskAssessmentRequest,
    V1RiskAssessmentResponse,
    V1RiskComponents,
    V1TouchedEndpoint,
)
from app.core.exceptions import BaseAppException
from app.domain.models.assessment import RiskAssessment
from app.domain.models.detection import (
    DetectionContext,
    DetectionEvent,
    DetectionMetrics,
)
from app.domain.models.investigation import (
    InvestigationResult,
    InvestigationTelemetry,
    TouchedEndpoint,
)

CANONICAL_CONFIDENCE_RANGE = "[0.0, 1.0]"
PERCENTAGE_CONFIDENCE_RANGE = "[0.0, 100.0]"
SCORE_PRECISION = Decimal("0.1")


def _json_safe_value(value: Any) -> Any:
    """Convert non-JSON-compliant objects (e.g. NaN, Inf, Decimal) to safe strings."""
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, Decimal):
        if not value.is_finite():
            return str(value)
        return float(value)
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, (str, int, bool)) or value is None:
        return value
    if isinstance(value, float):
        return value
    return repr(value)


class V1AdapterValidationError(BaseAppException, ValueError):
    """
    Raised when an inbound or outbound V1 boundary payload violates unit,
    range, type, or structural schema contracts.
    """

    def __init__(
        self,
        *,
        field: str,
        invalid_value: Any,
        expected: str,
        message: str | None = None,
        error_code: str = "V1_ADAPTER_VALIDATION_ERROR",
    ) -> None:
        safe_value = _json_safe_value(invalid_value)
        resolved_message = (
            message
            or f"Invalid value for '{field}': got {safe_value!r}; expected {expected}."
        )
        super().__init__(
            message=resolved_message,
            error_code=error_code,
            status_code=422,
            context={
                "field": field,
                "invalid_value": safe_value,
                "expected": expected,
            },
        )
        self.field = field
        self.invalid_value = safe_value
        self.expected = expected


_EVIDENCE_GATE_LOC_FIELDS = {
    "investigation_result",
    "touched_endpoints_detail",
    "evidence_summary",
    "event_frequency",
    "endpoints_touched",
    "endpoint_class",
    "telemetry",
}


def _from_pydantic_validation_error(
    exc: ValidationError, *, prefix: str
) -> V1AdapterValidationError:
    """Translate the first Pydantic ValidationError entry into V1AdapterValidationError."""
    errors = exc.errors()
    first = errors[0] if errors else {}
    loc_parts = [str(part) for part in first.get("loc", ()) if part != "__root__"]
    field_path = f"{prefix}.{'.'.join(loc_parts)}" if loc_parts else prefix
    invalid_val = first.get("input")
    err_msg = str(first.get("msg") or "Schema validation failed.")
    is_evidence_error = prefix == "investigation_result" and any(
        part in _EVIDENCE_GATE_LOC_FIELDS for part in loc_parts
    )
    return V1AdapterValidationError(
        field=field_path,
        invalid_value=invalid_val,
        expected=err_msg,
        message=f"Validation failed for '{field_path}': {err_msg}",
        error_code="INSUFFICIENT_EVIDENCE"
        if is_evidence_error
        else "V1_ADAPTER_VALIDATION_ERROR",
    )


def _validate_finite_float(
    value: Any,
    *,
    field_name: str,
    min_value: float,
    max_value: float,
    expected_desc: str,
) -> float:
    """Validate that a numeric value is finite, non-boolean, non-string, and bounded."""
    if value is None:
        raise V1AdapterValidationError(
            field=field_name,
            invalid_value=None,
            expected=expected_desc,
        )
    if isinstance(value, bool):
        raise V1AdapterValidationError(
            field=field_name,
            invalid_value=value,
            expected=expected_desc,
            message=(
                f"Invalid value for '{field_name}': booleans are not accepted; "
                f"expected {expected_desc}."
            ),
        )
    if not isinstance(value, (int, float, Decimal)):
        raise V1AdapterValidationError(
            field=field_name,
            invalid_value=value,
            expected=expected_desc,
        )

    try:
        dec_val = value if isinstance(value, Decimal) else Decimal(str(value))
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise V1AdapterValidationError(
            field=field_name,
            invalid_value=value,
            expected=expected_desc,
        ) from exc

    if not dec_val.is_finite():
        raise V1AdapterValidationError(
            field=field_name,
            invalid_value=value,
            expected=expected_desc,
        )

    num = float(dec_val)
    if not math.isfinite(num) or num < min_value or num > max_value:
        raise V1AdapterValidationError(
            field=field_name,
            invalid_value=value,
            expected=expected_desc,
        )
    return 0.0 if num == 0.0 else num


def normalize_confidence(
    value: float,
    *,
    confidence_unit: Literal["ratio", "percentage"] | None = None,
    field_name: str = "confidence",
) -> float:
    """
    Validate and normalize a confidence/certainty input onto the canonical [0.0, 1.0] scale.

    Rules:
    - Rejects None, bool (True/False), strings, and non-finite floats (NaN, Inf, -Inf).
    - When `confidence_unit` is None or "ratio": accepts strictly [0.0, 1.0] and rejects
      values > 1.0 (such as percentage-like 85.0 or 100.0) without guessing.
    - When `confidence_unit` is "percentage": validates [0.0, 100.0] and divides by 100
      using exact Decimal arithmetic before converting to float.
    """
    if confidence_unit not in (None, "ratio", "percentage"):
        raise V1AdapterValidationError(
            field=f"{field_name}_unit",
            invalid_value=confidence_unit,
            expected="'ratio' or 'percentage'",
        )

    if confidence_unit == "percentage":
        pct_num = _validate_finite_float(
            value,
            field_name=field_name,
            min_value=0.0,
            max_value=100.0,
            expected_desc=(
                f"finite numeric value in {PERCENTAGE_CONFIDENCE_RANGE} "
                "when confidence_unit='percentage'"
            ),
        )
        normalized = float(Decimal(str(pct_num)) / Decimal(100))
        return 0.0 if normalized == 0.0 else normalized

    return _validate_finite_float(
        value,
        field_name=field_name,
        min_value=0.0,
        max_value=1.0,
        expected_desc=(
            f"finite numeric value in {CANONICAL_CONFIDENCE_RANGE} (ratio scale) "
            "or explicit confidence_unit='percentage'"
        ),
    )


def to_domain_detection(
    payload: V1DetectionEvent | Mapping[str, Any],
    *,
    fallback_source_ip: str | None = None,
) -> DetectionEvent:
    """
    Adapt a V1 detection payload into an immutable domain `DetectionEvent` and `DetectionContext`.

    Enforces strict schema validation (extra='forbid'), unit-governed confidence
    normalization onto [0.0, 1.0], and consistent `source_ip` resolution.
    """
    if isinstance(payload, Mapping):
        try:
            validated = V1DetectionEvent.model_validate(payload)
        except ValidationError as exc:
            raise _from_pydantic_validation_error(
                exc, prefix="detection_event"
            ) from exc
    elif isinstance(payload, V1DetectionEvent):
        validated = payload
    else:
        raise V1AdapterValidationError(
            field="detection_event",
            invalid_value=type(payload).__name__,
            expected="V1DetectionEvent or mapping",
        )

    normalized_confidence = normalize_confidence(
        validated.metrics.confidence,
        confidence_unit=validated.metrics.confidence_unit,
        field_name="detection_event.metrics.confidence",
    )

    normalized_fidelity: Decimal | None = None
    if validated.metrics.fidelity is not None:
        fidelity_val = normalize_confidence(
            validated.metrics.fidelity,
            confidence_unit="ratio",
            field_name="detection_event.metrics.fidelity",
        )
        normalized_fidelity = Decimal(str(fidelity_val))

    normalized_accuracy_hint: Decimal | None = None
    if validated.metrics.rule_accuracy_hint is not None:
        hint_val = _validate_finite_float(
            validated.metrics.rule_accuracy_hint,
            field_name="detection_event.metrics.rule_accuracy_hint",
            min_value=0.0,
            max_value=100.0,
            expected_desc="finite numeric value in [0.0, 100.0]",
        )
        normalized_accuracy_hint = Decimal(str(hint_val))

    ctx_source_ip = validated.context.source_ip
    if (
        ctx_source_ip is not None
        and fallback_source_ip is not None
        and ctx_source_ip != fallback_source_ip
    ):
        raise V1AdapterValidationError(
            field="detection_event.context.source_ip",
            invalid_value=ctx_source_ip,
            expected=f"consistent with top-level source_ip ({fallback_source_ip})",
        )

    resolved_source_ip = ctx_source_ip or fallback_source_ip

    try:
        metrics = DetectionMetrics(
            confidence=Decimal(str(normalized_confidence)),
            fidelity=normalized_fidelity,
            rule_accuracy_hint=normalized_accuracy_hint,
        )
        context = DetectionContext(
            rule_id=validated.context.rule_id,
            rule_name=validated.context.rule_name,
            technique_id=validated.context.technique_id,
            source_ip=resolved_source_ip,
            destination_ip=validated.context.destination_ip,
            hostname=validated.context.hostname,
            username=validated.context.username,
            raw_payload=dict(validated.context.raw_payload),
        )
        return DetectionEvent(
            event_id=validated.event_id or uuid4(),
            correlation_id=validated.correlation_id,
            source_type=validated.source_type,
            severity=validated.severity,
            metrics=metrics,
            context=context,
            detected_at=validated.detected_at or datetime.now(UTC),
        )
    except ValueError as exc:
        raise V1AdapterValidationError(
            field="detection_event",
            invalid_value=str(exc),
            expected="valid DetectionEvent domain attributes",
            message=str(exc),
        ) from exc


def to_domain_investigation(
    payload: V1InvestigationResult | Mapping[str, Any] | None,
    *,
    expected_detection_event_id: UUID | None = None,
    expected_correlation_id: UUID | None = None,
) -> InvestigationResult:
    """
    Adapt a V1 investigation payload into an immutable domain `InvestigationResult`.

    Enforces strict investigation evidence sufficiency without injecting synthetic
    defaults: requires non-null payload, positive observed event count
    (`event_frequency >= 1`), positive `endpoints_touched >= 1`, at least one
    concrete `TouchedEndpoint`, valid `EndpointClass`, and non-empty
    `evidence_summary`. Validates optional finding confidence/certainty values
    via `normalize_confidence`.
    """
    if payload is None:
        raise V1AdapterValidationError(
            field="investigation_result",
            invalid_value=None,
            expected=(
                "non-null V1InvestigationResult with event_frequency >= 1, "
                "non-empty touched_endpoints_detail, and non-empty evidence_summary"
            ),
            error_code="INSUFFICIENT_EVIDENCE",
        )

    if isinstance(payload, Mapping):
        try:
            validated = V1InvestigationResult.model_validate(payload)
        except ValidationError as exc:
            raise _from_pydantic_validation_error(
                exc, prefix="investigation_result"
            ) from exc
    elif isinstance(payload, V1InvestigationResult):
        validated = payload
    else:
        raise V1AdapterValidationError(
            field="investigation_result",
            invalid_value=type(payload).__name__,
            expected="V1InvestigationResult or mapping",
            error_code="INSUFFICIENT_EVIDENCE",
        )

    if validated.telemetry.event_frequency < 1:
        raise V1AdapterValidationError(
            field="investigation_result.telemetry.event_frequency",
            invalid_value=validated.telemetry.event_frequency,
            expected="integer >= 1 (at least one observed event required)",
            error_code="INSUFFICIENT_EVIDENCE",
        )

    if validated.telemetry.endpoints_touched < 1:
        raise V1AdapterValidationError(
            field="investigation_result.telemetry.endpoints_touched",
            invalid_value=validated.telemetry.endpoints_touched,
            expected="integer >= 1 (at least one touched endpoint required)",
            error_code="INSUFFICIENT_EVIDENCE",
        )

    if not validated.touched_endpoints_detail:
        raise V1AdapterValidationError(
            field="investigation_result.touched_endpoints_detail",
            invalid_value=[],
            expected="non-empty list containing at least one touched endpoint",
            error_code="INSUFFICIENT_EVIDENCE",
        )

    if not validated.evidence_summary:
        raise V1AdapterValidationError(
            field="investigation_result.evidence_summary",
            invalid_value=validated.evidence_summary,
            expected="non-empty evidence_summary dictionary with investigation artifacts",
            error_code="INSUFFICIENT_EVIDENCE",
        )

    if (
        expected_correlation_id is not None
        and validated.correlation_id != expected_correlation_id
    ):
        raise V1AdapterValidationError(
            field="investigation_result.correlation_id",
            invalid_value=str(validated.correlation_id),
            expected=f"UUID matching detection_event.correlation_id ({expected_correlation_id})",
        )

    if (
        expected_detection_event_id is not None
        and validated.detection_event_id != expected_detection_event_id
    ):
        raise V1AdapterValidationError(
            field="investigation_result.detection_event_id",
            invalid_value=str(validated.detection_event_id),
            expected=(
                "UUID matching detection_event.event_id "
                f"({expected_detection_event_id})"
            ),
        )

    severity_hint_dec: Decimal | None = None
    if validated.telemetry.severity_hint is not None:
        hint_val = _validate_finite_float(
            validated.telemetry.severity_hint,
            field_name="investigation_result.telemetry.severity_hint",
            min_value=0.0,
            max_value=100.0,
            expected_desc="finite numeric value in [0.0, 100.0]",
        )
        severity_hint_dec = Decimal(str(hint_val))

    sanitized_evidence = dict(validated.evidence_summary)
    evidence_unit = sanitized_evidence.get("confidence_unit")
    for key in ("confidence", "certainty"):
        if key in sanitized_evidence:
            sanitized_evidence[key] = normalize_confidence(
                sanitized_evidence[key],
                confidence_unit=evidence_unit,
                field_name=f"investigation_result.evidence_summary.{key}",
            )

    try:
        telemetry = InvestigationTelemetry(
            event_frequency=validated.telemetry.event_frequency,
            endpoints_touched=validated.telemetry.endpoints_touched,
            endpoint_class=validated.telemetry.endpoint_class,
            historical_incident_count=validated.telemetry.historical_incident_count,
            severity_hint=severity_hint_dec,
        )
        touched_endpoints = [
            TouchedEndpoint(
                endpoint_id=ep.endpoint_id,
                endpoint_class=ep.endpoint_class,
                ip_address=ep.ip_address,
                is_compromised=ep.is_compromised,
            )
            for ep in validated.touched_endpoints_detail
        ]
        return InvestigationResult(
            investigation_id=validated.investigation_id or uuid4(),
            detection_event_id=validated.detection_event_id,
            correlation_id=validated.correlation_id,
            telemetry=telemetry,
            touched_endpoints=touched_endpoints,
            mitre_attack_techniques=list(validated.mitre_attack_techniques),
            evidence_summary=sanitized_evidence,
            investigated_at=validated.investigated_at or datetime.now(UTC),
        )
    except ValueError as exc:
        raise V1AdapterValidationError(
            field="investigation_result",
            invalid_value=str(exc),
            expected="valid InvestigationResult domain attributes",
            message=str(exc),
        ) from exc


def _quantize_score_float(value: Decimal, *, field_name: str) -> float:
    """Quantize a domain Decimal score to 1 decimal place (ROUND_HALF_UP) in [0.0, 100.0]."""
    if not isinstance(value, Decimal) or not value.is_finite():
        raise V1AdapterValidationError(
            field=field_name,
            invalid_value=value,
            expected="finite Decimal score in [0.0, 100.0]",
        )
    quantized = value.quantize(SCORE_PRECISION, rounding=ROUND_HALF_UP)
    if not (Decimal("0.0") <= quantized <= Decimal("100.0")):
        raise V1AdapterValidationError(
            field=field_name,
            invalid_value=quantized,
            expected="score in [0.0, 100.0]",
        )
    return float(quantized)


def to_v1_risk_response(
    assessment: RiskAssessment,
    *,
    policy_id: UUID | None = None,
    created_at: datetime | None = None,
) -> V1RiskAssessmentResponse:
    """
    Adapt an authoritative domain `RiskAssessment` into the strict `V1RiskAssessmentResponse`.

    Formats `risk_score` and component sub-scores to 1 decimal place on [0.0, 100.0]
    and omits internal-only domain attributes (`status`, `explanation_id`,
    `evidence_keys`, `computed_at`) and raw ORM fields.
    """
    if not isinstance(assessment, RiskAssessment):
        raise V1AdapterValidationError(
            field="assessment",
            invalid_value=type(assessment).__name__,
            expected="RiskAssessment domain entity",
        )

    components = V1RiskComponents(
        behavior=_quantize_score_float(
            assessment.components.behavior, field_name="components.behavior"
        ),
        frequency=_quantize_score_float(
            assessment.components.frequency, field_name="components.frequency"
        ),
        sensitivity=_quantize_score_float(
            assessment.components.sensitivity, field_name="components.sensitivity"
        ),
        history=_quantize_score_float(
            assessment.components.history, field_name="components.history"
        ),
    )

    applied_policy = V1AppliedPolicySummary(
        policy_id=str(assessment.applied_policy.policy_id),
        version=assessment.applied_policy.version,
        weights={
            str(k): float(v) for k, v in assessment.applied_policy.weights.items()
        },
        thresholds=dict(assessment.applied_policy.thresholds),
    )

    resolved_created_at = created_at or assessment.computed_at
    if resolved_created_at.tzinfo is None:
        resolved_created_at = resolved_created_at.replace(tzinfo=UTC)
    else:
        resolved_created_at = resolved_created_at.astimezone(UTC)

    return V1RiskAssessmentResponse(
        assessment_id=assessment.assessment_id,
        correlation_id=assessment.correlation_id,
        detection_id=assessment.detection_event_id,
        investigation_id=assessment.investigation_id,
        policy_id=policy_id or assessment.applied_policy.policy_id,
        source_ip=assessment.source_ip,
        risk_score=_quantize_score_float(
            assessment.risk_score, field_name="risk_score"
        ),
        rating=assessment.rating,
        components=components,
        applied_policy=applied_policy,
        created_at=resolved_created_at,
    )


def to_v1_containment_response(
    handoff: Mapping[str, Any],
) -> V1ContainmentActionResponse:
    """
    Adapt a persisted containment handoff record into the strict queued-acknowledgment
    `V1ContainmentActionResponse` contract.

    Guarantees `status="QUEUED_FOR_CONTAINMENT"`, `enforcement_executed=False`, and
    `execution_mode="ASYNC_HANDOFF_ONLY"`.
    """
    if not isinstance(handoff, Mapping):
        raise V1AdapterValidationError(
            field="containment_handoff",
            invalid_value=type(handoff).__name__,
            expected="mapping representing queued containment handoff",
        )

    queued_at_raw = handoff.get("queued_at")
    if isinstance(queued_at_raw, str):
        queued_at = datetime.fromisoformat(queued_at_raw)
    elif isinstance(queued_at_raw, datetime):
        queued_at = queued_at_raw
    else:
        raise V1AdapterValidationError(
            field="containment_handoff.queued_at",
            invalid_value=queued_at_raw,
            expected="UTC datetime or ISO-8601 timestamp",
        )

    if queued_at.tzinfo is None:
        queued_at = queued_at.replace(tzinfo=UTC)
    else:
        queued_at = queued_at.astimezone(UTC)

    action_type = str(handoff.get("action_type") or "")
    queue_ref = handoff.get("queue_reference_id")
    message = handoff.get("message") or (
        f"Containment handoff request ({action_type}) has been recorded with "
        f"queue_reference_id={queue_ref} and queued for downstream SOAR/enforcement "
        "orchestration. No enforcement action was executed synchronously in the V1 API path."
    )

    try:
        return V1ContainmentActionResponse(
            assessment_id=handoff["assessment_id"],
            tenant_id=handoff["tenant_id"],
            queue_reference_id=handoff["queue_reference_id"],
            action_type=action_type,
            status="QUEUED_FOR_CONTAINMENT",
            enforcement_executed=False,
            execution_mode="ASYNC_HANDOFF_ONLY",
            queued_at=queued_at,
            message=message,
        )
    except (KeyError, ValidationError) as exc:
        if isinstance(exc, ValidationError):
            raise _from_pydantic_validation_error(
                exc, prefix="containment_handoff"
            ) from exc
        raise V1AdapterValidationError(
            field=f"containment_handoff.{exc.args[0]}",
            invalid_value=None,
            expected="required containment handoff field",
        ) from exc


__all__ = [
    "V1AdapterValidationError",
    "V1AppliedPolicySummary",
    "V1ContainmentActionRequest",
    "V1ContainmentActionResponse",
    "V1DetectionContext",
    "V1DetectionEvent",
    "V1DetectionMetrics",
    "V1InvestigationResult",
    "V1InvestigationTelemetry",
    "V1RiskAssessmentOverrideRequest",
    "V1RiskAssessmentRequest",
    "V1RiskAssessmentResponse",
    "V1RiskComponents",
    "V1TouchedEndpoint",
    "normalize_confidence",
    "to_domain_detection",
    "to_domain_investigation",
    "to_v1_containment_response",
    "to_v1_risk_response",
]
