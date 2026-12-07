"""
Strict Version-1 (V1) API Pydantic v2 Request and Response Contracts.

Confidence Unit Governance:
    - Canonical scale: normalized unit interval [0.0, 1.0] (float, ratio scale).
    - If `confidence_unit` is omitted or set to "ratio", `confidence` MUST fall
      strictly within [0.0, 1.0]. Any value > 1.0 (e.g., percentage-like values
      such as 85.0 or 100.0) is rejected with HTTP 422 Unprocessable Entity so
      percentage vs. ratio ambiguity is never guessed silently.
    - If `confidence_unit` is explicitly set to "percentage", `confidence` MUST
      fall within [0.0, 100.0] and is normalized to [0.0, 1.0] via division by 100.0.
    - Edge cases: `NaN`, `Inf`, `-Inf`, booleans (`True`/`False`), strings, and
      `None` (for required fields) are unconditionally rejected.
"""

from __future__ import annotations

import math
from datetime import UTC, datetime
from decimal import Decimal
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.domain.models.enums import (
    DetectionSeverity,
    DetectionSourceType,
    EndpointClass,
    RiskCategory,
)


def _ensure_strict_finite_number(value: Any, *, field_name: str) -> float:
    """Reject booleans, strings, non-numerics, and non-finite floats before Pydantic coercion."""
    if value is None:
        raise ValueError(f"Field '{field_name}' cannot be null.")
    if isinstance(value, bool):
        raise ValueError(
            f"Field '{field_name}' does not accept boolean values (got {value!r}); "
            "expected a finite numeric float."
        )
    if not isinstance(value, (int, float, Decimal)):
        raise ValueError(
            f"Field '{field_name}' must be a finite numeric value, got {type(value).__name__} ({value!r})."
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        raise ValueError(
            f"Field '{field_name}' must be a finite number (NaN/Inf/-Inf are prohibited), got {value!r}."
        )
    return 0.0 if numeric == 0.0 else numeric


def _ensure_strict_non_bool_int(
    value: Any, *, field_name: str, min_value: int = 0
) -> int:
    """Reject booleans, floats, and strings for integer telemetry counters."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"Field '{field_name}' must be a non-boolean integer, got {type(value).__name__} ({value!r})."
        )
    if value < min_value:
        raise ValueError(f"Field '{field_name}' must be >= {min_value}, got {value}.")
    return value


class V1DetectionMetrics(BaseModel):
    """
    Strict V1 detection confidence and precision metrics.

    Confidence is governed on the normalized [0.0, 1.0] unit interval by default.
    Percentage inputs require explicit `confidence_unit='percentage'`.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    confidence: Annotated[
        float,
        Field(
            ...,
            description=(
                "Detector confidence score. Canonical V1 unit is normalized ratio in "
                "[0.0, 1.0] (4-decimal precision preserved internally). Values > 1.0 "
                "(e.g. 85.0 or 100.0) are rejected with HTTP 422 unless "
                "`confidence_unit='percentage'` is explicitly provided (valid range [0.0, 100.0]). "
                "Booleans, strings, NaN, Inf, -Inf, and null are always rejected."
            ),
            examples=[0.9],
        ),
    ]
    confidence_unit: Annotated[
        Literal["ratio", "percentage"] | None,
        Field(
            default=None,
            description=(
                "Optional unit discriminator for `confidence`. Defaults to 'ratio' "
                "([0.0, 1.0]) when omitted. Set to 'percentage' to pass [0.0, 100.0] "
                "values converted deterministically via confidence / 100.0."
            ),
        ),
    ]
    fidelity: Annotated[
        float | None,
        Field(
            default=None,
            description=(
                "Optional detector rule fidelity on the normalized [0.0, 1.0] unit "
                "interval (2-decimal rounding internally). Booleans, strings, NaN, Inf, "
                "-Inf, and values outside [0.0, 1.0] are rejected."
            ),
            examples=[1.0],
        ),
    ]
    rule_accuracy_hint: Annotated[
        float | None,
        Field(
            default=None,
            description=(
                "Optional historical rule accuracy hint on [0.0, 100.0] percentage "
                "scale. Booleans, strings, NaN, Inf, -Inf, and out-of-range values "
                "are rejected."
            ),
            examples=[95.0],
        ),
    ]

    @field_validator("confidence", mode="before")
    @classmethod
    def validate_confidence_type(cls, v: Any) -> float:
        return _ensure_strict_finite_number(v, field_name="confidence")

    @field_validator("fidelity", mode="before")
    @classmethod
    def validate_fidelity(cls, v: Any) -> float | None:
        if v is None:
            return None
        num = _ensure_strict_finite_number(v, field_name="fidelity")
        if not (0.0 <= num <= 1.0):
            raise ValueError(
                f"Field 'fidelity' must lie strictly within [0.0, 1.0], got {num}."
            )
        return num

    @field_validator("rule_accuracy_hint", mode="before")
    @classmethod
    def validate_rule_accuracy_hint(cls, v: Any) -> float | None:
        if v is None:
            return None
        num = _ensure_strict_finite_number(v, field_name="rule_accuracy_hint")
        if not (0.0 <= num <= 100.0):
            raise ValueError(
                f"Field 'rule_accuracy_hint' must lie strictly within [0.0, 100.0], got {num}."
            )
        return num

    @model_validator(mode="after")
    def validate_confidence_unit_bounds(self) -> V1DetectionMetrics:
        unit = self.confidence_unit or "ratio"
        if unit == "ratio":
            if not (0.0 <= self.confidence <= 1.0):
                raise ValueError(
                    "Field 'confidence' must be within [0.0, 1.0] when "
                    f"confidence_unit is '{unit}' (or omitted); got {self.confidence}. "
                    "Supply confidence_unit='percentage' for [0.0, 100.0] values."
                )
        elif not (0.0 <= self.confidence <= 100.0):
            raise ValueError(
                "Field 'confidence' must be within [0.0, 100.0] when "
                f"confidence_unit='percentage'; got {self.confidence}."
            )
        return self


class V1DetectionContext(BaseModel):
    """Strict V1 host, user, signature, and network context for a detection event."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    rule_id: Annotated[
        str,
        Field(
            ..., min_length=1, max_length=128, description="Detection rule identifier."
        ),
    ]
    rule_name: Annotated[
        str,
        Field(
            ..., min_length=1, max_length=255, description="Human-readable rule name."
        ),
    ]
    technique_id: Annotated[
        str | None,
        Field(
            default=None,
            max_length=64,
            description="Optional MITRE ATT&CK technique ID.",
        ),
    ]
    source_ip: Annotated[
        str | None,
        Field(
            default=None,
            min_length=1,
            max_length=45,
            description="Source IPv4/IPv6 address.",
        ),
    ]
    destination_ip: Annotated[
        str | None,
        Field(
            default=None,
            min_length=1,
            max_length=45,
            description="Destination IPv4/IPv6 address.",
        ),
    ]
    hostname: Annotated[
        str | None,
        Field(
            default=None, min_length=1, max_length=255, description="Observed hostname."
        ),
    ]
    username: Annotated[
        str | None,
        Field(
            default=None, min_length=1, max_length=128, description="Observed username."
        ),
    ]
    raw_payload: Annotated[
        dict[str, Any],
        Field(default_factory=dict, description="Raw sensor payload attributes."),
    ]


class V1DetectionEvent(BaseModel):
    """Strict V1 inbound detection event contract."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    event_id: Annotated[
        UUID | None,
        Field(
            default=None,
            description="Optional detection event UUID; generated if omitted.",
        ),
    ]
    correlation_id: Annotated[
        UUID,
        Field(..., description="Required distributed correlation UUID."),
    ]
    source_type: Annotated[
        DetectionSourceType,
        Field(..., description="Telemetry origin source type."),
    ]
    severity: Annotated[
        DetectionSeverity,
        Field(..., description="Initial sensor alert severity tier."),
    ]
    detected_at: Annotated[
        datetime | None,
        Field(
            default=None,
            description="Optional UTC timestamp when the detection occurred.",
        ),
    ]
    metrics: Annotated[
        V1DetectionMetrics,
        Field(
            ..., description="Unit-governed detection confidence and precision metrics."
        ),
    ]
    context: Annotated[
        V1DetectionContext,
        Field(..., description="Host, user, rule, and network context."),
    ]


class V1TouchedEndpoint(BaseModel):
    """Strict V1 asset record observed during investigation."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    endpoint_id: Annotated[
        str,
        Field(
            ...,
            min_length=1,
            max_length=128,
            description="Asset tag, hostname, or UUID.",
        ),
    ]
    endpoint_class: Annotated[
        EndpointClass,
        Field(..., description="Explicit sensitivity classification of this asset."),
    ]
    ip_address: Annotated[
        str | None,
        Field(
            default=None, min_length=1, max_length=45, description="Asset IP address."
        ),
    ]
    is_compromised: Annotated[
        bool,
        Field(
            default=False,
            description="Whether active compromise was confirmed on this asset.",
        ),
    ]


class V1InvestigationTelemetry(BaseModel):
    """Strict V1 numerical and categorical investigation telemetry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_frequency: Annotated[
        int,
        Field(
            ...,
            ge=1,
            description=(
                "Observed recurrence count across the correlation window; "
                "must be >= 1 (positive observed event evidence required)."
            ),
        ),
    ]
    endpoints_touched: Annotated[
        int,
        Field(
            ...,
            ge=1,
            description=("Unique endpoints touched in lateral activity; must be >= 1."),
        ),
    ]
    endpoint_class: Annotated[
        EndpointClass,
        Field(
            ...,
            description=(
                "Explicitly supplied dominant or highest-severity endpoint "
                "sensitivity tier (never defaulted)."
            ),
        ),
    ]
    historical_incident_count: Annotated[
        int,
        Field(
            ...,
            ge=0,
            description="Prior confirmed incidents associated with the source.",
        ),
    ]
    severity_hint: Annotated[
        float | None,
        Field(
            default=None,
            description=(
                "Optional investigation severity hint on [0.0, 100.0] scale. "
                "Booleans, strings, NaN, Inf, -Inf, and out-of-range values are rejected."
            ),
        ),
    ]

    @field_validator("event_frequency", "endpoints_touched", mode="before")
    @classmethod
    def validate_positive_counters(cls, v: Any, info: Any) -> int:
        return _ensure_strict_non_bool_int(v, field_name=info.field_name, min_value=1)

    @field_validator("historical_incident_count", mode="before")
    @classmethod
    def validate_non_negative_counters(cls, v: Any, info: Any) -> int:
        return _ensure_strict_non_bool_int(v, field_name=info.field_name, min_value=0)

    @field_validator("severity_hint", mode="before")
    @classmethod
    def validate_severity_hint(cls, v: Any) -> float | None:
        if v is None:
            return None
        num = _ensure_strict_finite_number(v, field_name="severity_hint")
        if not (0.0 <= num <= 100.0):
            raise ValueError(
                f"Field 'severity_hint' must lie strictly within [0.0, 100.0], got {num}."
            )
        return num


class V1InvestigationResult(BaseModel):
    """Strict V1 inbound investigation findings contract."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    investigation_id: Annotated[
        UUID | None,
        Field(default=None, description="Optional investigation UUID."),
    ]
    detection_event_id: Annotated[
        UUID,
        Field(..., description="Originating detection event UUID."),
    ]
    correlation_id: Annotated[
        UUID,
        Field(
            ..., description="Distributed correlation UUID matching detection_event."
        ),
    ]
    telemetry: Annotated[
        V1InvestigationTelemetry,
        Field(..., description="Correlated counts and endpoint sensitivity metrics."),
    ]
    touched_endpoints_detail: Annotated[
        list[V1TouchedEndpoint],
        Field(
            ...,
            min_length=1,
            description=(
                "Non-empty list of concrete assets touched during investigation "
                "(at least 1 endpoint required)."
            ),
        ),
    ]
    mitre_attack_techniques: Annotated[
        list[str],
        Field(
            default_factory=list, description="Correlated MITRE ATT&CK technique IDs."
        ),
    ]
    evidence_summary: Annotated[
        dict[str, Any],
        Field(
            ...,
            min_length=1,
            description=(
                "Non-empty structured investigation evidence summary "
                "(at least 1 concrete evidence artifact required)."
            ),
        ),
    ]
    investigated_at: Annotated[
        datetime | None,
        Field(
            default=None,
            description="Optional UTC timestamp when investigation completed.",
        ),
    ]


class V1RiskAssessmentRequest(BaseModel):
    """
    Strict V1 ingestion contract for POST /v1/risk-assessments.

    Rejects unknown fields (extra='forbid') and requires explicit detection_event
    and investigation_result payloads without synthetic defaults.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    source_ip: Annotated[
        str | None,
        Field(
            default=None,
            min_length=1,
            max_length=45,
            description=(
                "Optional top-level source IPv4/IPv6 address when omitted from "
                "detection_event.context.source_ip."
            ),
        ),
    ]
    detection_event: Annotated[
        V1DetectionEvent,
        Field(
            ..., description="Detection signal payload with unit-governed confidence."
        ),
    ]
    investigation_result: Annotated[
        V1InvestigationResult,
        Field(..., description="Correlated investigation findings payload."),
    ]


class V1RiskComponents(BaseModel):
    """Normalized deterministic component sub-scores on [0.0, 100.0] (1-decimal precision)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    behavior: Annotated[
        float,
        Field(..., ge=0.0, le=100.0, description="Behavior sub-score in [0.0, 100.0]."),
    ]
    frequency: Annotated[
        float,
        Field(
            ..., ge=0.0, le=100.0, description="Frequency sub-score in [0.0, 100.0]."
        ),
    ]
    sensitivity: Annotated[
        float,
        Field(
            ..., ge=0.0, le=100.0, description="Sensitivity sub-score in [0.0, 100.0]."
        ),
    ]
    history: Annotated[
        float,
        Field(..., ge=0.0, le=100.0, description="History sub-score in [0.0, 100.0]."),
    ]


class V1AppliedPolicySummary(BaseModel):
    """Sanitized summary of the active risk policy applied during evaluation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_id: Annotated[str, Field(..., description="Applied policy UUID string.")]
    version: Annotated[
        str, Field(..., description="Immutable policy version identifier.")
    ]
    weights: Annotated[
        dict[str, float],
        Field(..., description="Component weights applied during scoring."),
    ]
    thresholds: Annotated[
        dict[str, Any],
        Field(..., description="Category threshold boundaries active during scoring."),
    ]


class V1RiskAssessmentResponse(BaseModel):
    """
    Exact V1 risk assessment response contract returned by POST /v1/risk-assessments.

    Excludes internal-only domain attributes (`status`, `explanation_id`,
    `evidence_keys`, `computed_at`) and raw ORM columns (`detection_event_id`,
    `components_snapshot`, `applied_policy_snapshot`, `override_*`).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    assessment_id: Annotated[UUID, Field(..., description="Unique assessment UUID.")]
    correlation_id: Annotated[
        UUID, Field(..., description="Distributed correlation UUID.")
    ]
    detection_id: Annotated[
        UUID, Field(..., description="Originating detection event UUID.")
    ]
    investigation_id: Annotated[
        UUID, Field(..., description="Correlated investigation UUID.")
    ]
    policy_id: Annotated[UUID, Field(..., description="Evaluated risk policy UUID.")]
    source_ip: Annotated[
        str | None, Field(default=None, description="Evaluated source IP.")
    ]
    risk_score: Annotated[
        float,
        Field(
            ...,
            ge=0.0,
            le=100.0,
            description="Deterministic composite risk score in [0.0, 100.0] (1-decimal precision).",
        ),
    ]
    rating: Annotated[
        RiskCategory,
        Field(
            ..., description="Categorical risk rating resolved from policy thresholds."
        ),
    ]
    components: Annotated[
        V1RiskComponents,
        Field(..., description="Deterministic component sub-scores on [0.0, 100.0]."),
    ]
    applied_policy: Annotated[
        V1AppliedPolicySummary,
        Field(..., description="Sanitized snapshot of the applied risk policy."),
    ]
    created_at: Annotated[
        datetime,
        Field(..., description="UTC timestamp when the risk assessment was persisted."),
    ]

    @field_validator("created_at")
    @classmethod
    def ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            return v.replace(tzinfo=UTC)
        return v.astimezone(UTC)
