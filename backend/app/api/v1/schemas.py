"""
Strict Version-1 (V1) API Pydantic v2 Request and Response Contracts.

Enforces strict integration boundary validation across all inbound payloads:
1. Unknown-field rejection (`extra="forbid"`) on every inbound/outbound model.
2. No implicit type coercion (rejects booleans/strings on numeric fields,
   whitespace-only strings, null bytes, and ASCII control characters).
3. Canonical UUID and allowlist-governed external identifier validation.
4. Timezone-aware ISO-8601 timestamp validation with temporal bounds.
5. Unit-governed confidence validation on [0.0, 1.0] (or explicit percentage).
6. Bounded event counts, IPv4/IPv6 addresses, RFC-1123 hostnames/endpoint IDs,
   MITRE ATT&CK IDs, collection cardinalities, and recursive dictionary limits.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from app.domain.models.enums import (
    DetectionSeverity,
    DetectionSourceType,
    EndpointClass,
    RiskCategory,
)

# ---------------------------------------------------------------------------
# Boundary Constants & Allowlist Patterns
# ---------------------------------------------------------------------------

MAX_ID_LENGTH = 128
MAX_HOSTNAME_LENGTH = 253
MAX_RULE_NAME_LENGTH = 255
MAX_FREE_TEXT_LENGTH = 2000

MAX_EVENT_FREQUENCY = 10_000_000
MAX_ENDPOINTS_TOUCHED = 100_000
MAX_HISTORICAL_INCIDENTS = 1_000_000

MAX_TOUCHED_ENDPOINTS_CARDINALITY = 500
MAX_MITRE_TECHNIQUES_CARDINALITY = 100

MAX_DICT_DEPTH = 5
MAX_DICT_KEYS = 100
MAX_DICT_KEY_LENGTH = 128
MAX_DICT_STRING_VALUE_LENGTH = 16_384
MAX_DICT_JSON_BYTES = 262_144  # 256 KiB

MIN_VALID_TIMESTAMP = datetime(2000, 1, 1, tzinfo=UTC)
MAX_FUTURE_SKEW = timedelta(minutes=5)

ID_ALLOWLIST_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
CANONICAL_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
RFC1123_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
MITRE_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


# ---------------------------------------------------------------------------
# Reusable Boundary Validator Functions
# ---------------------------------------------------------------------------


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def validate_clean_text(
    value: Any,
    *,
    field_name: str = "text",
    min_length: int = 1,
    max_length: int = MAX_FREE_TEXT_LENGTH,
) -> str:
    """Reject non-strings, control characters, null bytes, and whitespace-only strings."""
    if not isinstance(value, str):
        raise ValueError(
            f"Field '{field_name}' must be a string, got {type(value).__name__}."
        )
    if _has_control_chars(value):
        raise ValueError(
            f"Field '{field_name}' contains prohibited control characters or null bytes."
        )
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"Field '{field_name}' cannot be empty or whitespace-only.")
    if len(stripped) < min_length or len(stripped) > max_length:
        raise ValueError(
            f"Field '{field_name}' length must be within [{min_length}, {max_length}], "
            f"got {len(stripped)}."
        )
    return stripped


def validate_strict_uuid(value: Any, *, field_name: str = "id") -> UUID:
    """Enforce strict canonical hyphenated UUID parsing."""
    if isinstance(value, UUID):
        return value
    if not isinstance(value, str):
        raise ValueError(
            f"Field '{field_name}' must be a canonical UUID string, got {type(value).__name__}."
        )
    if _has_control_chars(value) or value != value.strip():
        raise ValueError(
            f"Field '{field_name}' must be a canonical UUID without whitespace or control characters."
        )
    if not CANONICAL_UUID_RE.fullmatch(value):
        raise ValueError(
            f"Field '{field_name}' must be a valid canonical UUID (8-4-4-4-12 hex format), "
            f"got {value!r}."
        )
    return UUID(value)


def validate_external_id(
    value: Any,
    *,
    field_name: str = "id",
    min_length: int = 1,
    max_length: int = MAX_ID_LENGTH,
) -> str:
    """Validate string-based external identifiers against strict allowlist and bounds."""
    if not isinstance(value, str):
        raise ValueError(
            f"Field '{field_name}' must be a string identifier, got {type(value).__name__}."
        )
    if _has_control_chars(value) or value != value.strip():
        raise ValueError(
            f"Field '{field_name}' must not contain whitespace or control characters."
        )
    if not (min_length <= len(value) <= max_length):
        raise ValueError(
            f"Field '{field_name}' length must be within [{min_length}, {max_length}], "
            f"got {len(value)}."
        )
    if ".." in value or not ID_ALLOWLIST_RE.fullmatch(value):
        raise ValueError(
            f"Field '{field_name}' contains invalid characters; allowed pattern is "
            "^[A-Za-z0-9._:-]+$ without path traversal sequences."
        )
    return value


def validate_iso8601_utc_timestamp(
    value: Any, *, field_name: str = "timestamp"
) -> datetime:
    """Enforce timezone-aware ISO-8601 datetime strings within plausible temporal bounds."""
    if isinstance(value, (bool, int, float)):
        raise ValueError(
            f"Field '{field_name}' must be a timezone-aware ISO-8601 datetime string, "
            f"not numeric/boolean ({value!r})."
        )
    if isinstance(value, str):
        if _has_control_chars(value) or value != value.strip() or not value:
            raise ValueError(
                f"Field '{field_name}' must be a non-empty ISO-8601 datetime string "
                "without surrounding whitespace or control characters."
            )
        if "T" not in value and "t" not in value and " " not in value:
            raise ValueError(
                f"Field '{field_name}' must include both date and time components "
                "(ISO-8601 datetime)."
            )
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError as exc:
            raise ValueError(
                f"Field '{field_name}' is not a valid ISO-8601 datetime: {value!r}."
            ) from exc
    elif isinstance(value, datetime):
        parsed = value
    else:
        raise ValueError(
            f"Field '{field_name}' must be an ISO-8601 datetime string, "
            f"got {type(value).__name__}."
        )

    if parsed.tzinfo is None or parsed.tzinfo.utcoffset(parsed) is None:
        raise ValueError(
            f"Field '{field_name}' must include an explicit timezone offset "
            "(timezone-naive timestamps are rejected)."
        )

    utc_dt = parsed.astimezone(UTC)
    max_allowed = datetime.now(UTC) + MAX_FUTURE_SKEW
    if utc_dt < MIN_VALID_TIMESTAMP:
        raise ValueError(
            f"Field '{field_name}' timestamp {utc_dt.isoformat()} predates minimum "
            f"supported boundary ({MIN_VALID_TIMESTAMP.isoformat()})."
        )
    if utc_dt > max_allowed:
        raise ValueError(
            f"Field '{field_name}' timestamp {utc_dt.isoformat()} exceeds allowed "
            "future clock-skew tolerance (5 minutes)."
        )
    return utc_dt


def validate_strict_ip_address(value: Any, *, field_name: str = "ip_address") -> str:
    """Validate IPv4/IPv6 host addresses via ipaddress.ip_address (rejects CIDR/invalid octets)."""
    if not isinstance(value, str):
        raise ValueError(
            f"Field '{field_name}' must be an IPv4/IPv6 address string, "
            f"got {type(value).__name__}."
        )
    if _has_control_chars(value) or value != value.strip() or not value:
        raise ValueError(
            f"Field '{field_name}' must be a non-empty IP address without whitespace "
            "or control characters."
        )
    if "/" in value:
        raise ValueError(
            f"Field '{field_name}' must be a host IP address, not a CIDR block ({value!r})."
        )
    try:
        ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(
            f"Field '{field_name}' is not a valid IPv4 or IPv6 address: {value!r}."
        ) from exc
    return value


def validate_rfc1123_hostname(value: Any, *, field_name: str = "hostname") -> str:
    """Validate hostnames and asset identifiers against RFC-1123 label rules."""
    if not isinstance(value, str):
        raise ValueError(
            f"Field '{field_name}' must be a string, got {type(value).__name__}."
        )
    if _has_control_chars(value) or value != value.strip() or not value:
        raise ValueError(
            f"Field '{field_name}' cannot be empty or contain whitespace/control characters."
        )
    if len(value) > MAX_HOSTNAME_LENGTH or not RFC1123_HOSTNAME_RE.fullmatch(value):
        raise ValueError(
            f"Field '{field_name}' must be a valid RFC-1123 hostname/asset identifier "
            f"(1..{MAX_HOSTNAME_LENGTH} chars), got {value!r}."
        )
    return value


def validate_mitre_technique(value: Any) -> str:
    """Validate a single MITRE ATT&CK technique identifier (e.g. T1059 or T1059.001)."""
    if not isinstance(value, str):
        raise ValueError(
            f"MITRE ATT&CK technique ID must be a string, got {type(value).__name__}."
        )
    if _has_control_chars(value) or value != value.strip():
        raise ValueError(
            "MITRE ATT&CK technique ID must not contain whitespace or control characters."
        )
    if not MITRE_TECHNIQUE_RE.fullmatch(value):
        raise ValueError(
            f"Invalid MITRE ATT&CK technique ID {value!r}; expected format ^T\\d{{4}}(\\.\\d{{3}})?$."
        )
    return value


def validate_bounded_dict(
    value: Any,
    *,
    field_name: str = "payload",
    require_non_empty: bool = False,
) -> dict[str, Any]:
    """
    Validate dynamic dictionary payloads for nesting depth, key hygiene,
    cardinality, string leaf bounds, and serialized JSON byte size.
    """
    if not isinstance(value, dict):
        raise ValueError(
            f"Field '{field_name}' must be a JSON object, got {type(value).__name__}."
        )
    if require_non_empty and len(value) == 0:
        raise ValueError(
            f"Field '{field_name}' must be non-empty (at least 1 artifact key required)."
        )

    total_keys = 0

    def _walk(node: Any, depth: int) -> None:
        nonlocal total_keys
        if isinstance(node, dict):
            if depth > MAX_DICT_DEPTH:
                raise ValueError(
                    f"Field '{field_name}' exceeds maximum nesting depth of {MAX_DICT_DEPTH}."
                )
            for k, v in node.items():
                if not isinstance(k, str):
                    raise ValueError(
                        f"Field '{field_name}' dictionary keys must be strings, got {type(k).__name__}."
                    )
                if _has_control_chars(k) or not k.strip():
                    raise ValueError(
                        f"Field '{field_name}' contains empty, whitespace-only, or control-character key {k!r}."
                    )
                if len(k) > MAX_DICT_KEY_LENGTH:
                    raise ValueError(
                        f"Field '{field_name}' key length ({len(k)}) exceeds limit of {MAX_DICT_KEY_LENGTH}."
                    )
                total_keys += 1
                if total_keys > MAX_DICT_KEYS:
                    raise ValueError(
                        f"Field '{field_name}' exceeds maximum key count of {MAX_DICT_KEYS}."
                    )
                _walk(v, depth + 1)
        elif isinstance(node, (list, tuple)):
            if depth > MAX_DICT_DEPTH:
                raise ValueError(
                    f"Field '{field_name}' exceeds maximum nesting depth of {MAX_DICT_DEPTH}."
                )
            for item in node:
                _walk(item, depth + 1)
        elif isinstance(node, str):
            if _has_control_chars(node) or not node.strip():
                raise ValueError(
                    f"Field '{field_name}' contains whitespace-only or control-character string value."
                )
            if len(node) > MAX_DICT_STRING_VALUE_LENGTH:
                raise ValueError(
                    f"Field '{field_name}' string value length ({len(node)}) exceeds "
                    f"limit of {MAX_DICT_STRING_VALUE_LENGTH} characters."
                )
        elif isinstance(node, float) and not math.isfinite(node):
            raise ValueError(
                f"Field '{field_name}' contains non-finite float value ({node!r})."
            )

    _walk(value, 1)

    try:
        serialized = json.dumps(value, allow_nan=False, separators=(",", ":")).encode(
            "utf-8"
        )
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"Field '{field_name}' must be strictly JSON-serializable: {exc}"
        ) from exc

    if len(serialized) > MAX_DICT_JSON_BYTES:
        raise ValueError(
            f"Field '{field_name}' serialized JSON size ({len(serialized)} bytes) "
            f"exceeds maximum allowed limit of {MAX_DICT_JSON_BYTES} bytes (256 KiB)."
        )

    return value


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
    value: Any,
    *,
    field_name: str,
    min_value: int = 0,
    max_value: int | None = None,
) -> int:
    """Reject booleans, floats, and strings for integer telemetry counters."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"Field '{field_name}' must be a non-boolean integer, got {type(value).__name__} ({value!r})."
        )
    if value < min_value:
        raise ValueError(f"Field '{field_name}' must be >= {min_value}, got {value}.")
    if max_value is not None and value > max_value:
        raise ValueError(f"Field '{field_name}' must be <= {max_value}, got {value}.")
    return value


# Annotated reusable Pydantic types
StrictUUID = Annotated[
    UUID,
    BeforeValidator(lambda v: validate_strict_uuid(v, field_name="uuid")),
]
StrictExternalId = Annotated[
    str,
    BeforeValidator(lambda v: validate_external_id(v, field_name="identifier")),
]
StrictIPAddress = Annotated[
    str,
    BeforeValidator(lambda v: validate_strict_ip_address(v, field_name="ip_address")),
]
StrictHostname = Annotated[
    str,
    BeforeValidator(lambda v: validate_rfc1123_hostname(v, field_name="hostname")),
]
StrictUTCTimestamp = Annotated[
    datetime,
    BeforeValidator(
        lambda v: validate_iso8601_utc_timestamp(v, field_name="timestamp")
    ),
]
StrictMitreTechnique = Annotated[str, AfterValidator(validate_mitre_technique)]


# ---------------------------------------------------------------------------
# Strict V1 Request & Response Schemas
# ---------------------------------------------------------------------------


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

    model_config = ConfigDict(extra="forbid")

    rule_id: Annotated[
        str,
        Field(
            ..., description="Detection rule identifier matching ^[A-Za-z0-9._:-]+$."
        ),
    ]
    rule_name: Annotated[
        str,
        Field(..., description="Human-readable rule name (1..255 chars)."),
    ]
    technique_id: Annotated[
        StrictMitreTechnique | None,
        Field(default=None, description="Optional MITRE ATT&CK technique ID."),
    ]
    source_ip: Annotated[
        StrictIPAddress | None,
        Field(default=None, description="Source IPv4/IPv6 host address."),
    ]
    destination_ip: Annotated[
        StrictIPAddress | None,
        Field(default=None, description="Destination IPv4/IPv6 host address."),
    ]
    hostname: Annotated[
        StrictHostname | None,
        Field(default=None, description="Observed RFC-1123 hostname."),
    ]
    username: Annotated[
        str | None,
        Field(default=None, description="Observed username (1..128 chars)."),
    ]
    raw_payload: Annotated[
        dict[str, Any],
        Field(
            default_factory=dict,
            description=(
                "Bounded raw sensor payload attributes (max depth 5, max 100 keys, "
                "max 256 KiB JSON)."
            ),
        ),
    ]

    @field_validator("rule_id", mode="before")
    @classmethod
    def validate_rule_id(cls, v: Any) -> str:
        return validate_external_id(v, field_name="rule_id")

    @field_validator("rule_name", mode="before")
    @classmethod
    def validate_rule_name(cls, v: Any) -> str:
        return validate_clean_text(
            v, field_name="rule_name", min_length=1, max_length=MAX_RULE_NAME_LENGTH
        )

    @field_validator("username", mode="before")
    @classmethod
    def validate_username(cls, v: Any) -> str | None:
        if v is None:
            return None
        return validate_clean_text(
            v, field_name="username", min_length=1, max_length=MAX_ID_LENGTH
        )

    @field_validator("raw_payload", mode="before")
    @classmethod
    def validate_raw_payload(cls, v: Any) -> dict[str, Any]:
        return validate_bounded_dict(
            v, field_name="raw_payload", require_non_empty=False
        )


class V1DetectionEvent(BaseModel):
    """Strict V1 inbound detection event contract."""

    model_config = ConfigDict(extra="forbid")

    event_id: Annotated[
        StrictUUID | None,
        Field(
            default=None,
            description="Optional canonical detection event UUID; generated if omitted.",
        ),
    ]
    correlation_id: Annotated[
        StrictUUID,
        Field(..., description="Required canonical distributed correlation UUID."),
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
        StrictUTCTimestamp | None,
        Field(
            default=None,
            description=(
                "Optional timezone-aware ISO-8601 UTC timestamp when detection occurred "
                "(>= 2000-01-01T00:00:00Z and <= now + 5m)."
            ),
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

    model_config = ConfigDict(extra="forbid", frozen=True)

    endpoint_id: Annotated[
        StrictHostname,
        Field(..., description="RFC-1123 asset tag, hostname, or UUID."),
    ]
    endpoint_class: Annotated[
        EndpointClass,
        Field(..., description="Explicit sensitivity classification of this asset."),
    ]
    ip_address: Annotated[
        StrictIPAddress | None,
        Field(default=None, description="Asset IPv4/IPv6 host address."),
    ]
    is_compromised: Annotated[
        bool,
        Field(
            default=False,
            description="Whether active compromise was confirmed on this asset.",
        ),
    ]

    @field_validator("is_compromised", mode="before")
    @classmethod
    def validate_strict_bool(cls, v: Any) -> bool:
        if not isinstance(v, bool):
            raise ValueError(
                f"Field 'is_compromised' must be a strict boolean, got {type(v).__name__}."
            )
        return v


class V1InvestigationTelemetry(BaseModel):
    """Strict V1 numerical and categorical investigation telemetry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_frequency: Annotated[
        int,
        Field(
            ...,
            ge=1,
            le=MAX_EVENT_FREQUENCY,
            description=(
                "Observed recurrence count across the correlation window "
                "(1 <= event_frequency <= 10,000,000)."
            ),
        ),
    ]
    endpoints_touched: Annotated[
        int,
        Field(
            ...,
            ge=1,
            le=MAX_ENDPOINTS_TOUCHED,
            description=(
                "Unique endpoints touched in lateral activity "
                "(1 <= endpoints_touched <= 100,000)."
            ),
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
            le=MAX_HISTORICAL_INCIDENTS,
            description=(
                "Prior confirmed incidents associated with the source "
                "(0 <= historical_incident_count <= 1,000,000)."
            ),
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

    @field_validator("event_frequency", mode="before")
    @classmethod
    def validate_event_frequency(cls, v: Any) -> int:
        return _ensure_strict_non_bool_int(
            v,
            field_name="event_frequency",
            min_value=1,
            max_value=MAX_EVENT_FREQUENCY,
        )

    @field_validator("endpoints_touched", mode="before")
    @classmethod
    def validate_endpoints_touched(cls, v: Any) -> int:
        return _ensure_strict_non_bool_int(
            v,
            field_name="endpoints_touched",
            min_value=1,
            max_value=MAX_ENDPOINTS_TOUCHED,
        )

    @field_validator("historical_incident_count", mode="before")
    @classmethod
    def validate_historical_incident_count(cls, v: Any) -> int:
        return _ensure_strict_non_bool_int(
            v,
            field_name="historical_incident_count",
            min_value=0,
            max_value=MAX_HISTORICAL_INCIDENTS,
        )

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

    model_config = ConfigDict(extra="forbid")

    investigation_id: Annotated[
        StrictUUID | None,
        Field(default=None, description="Optional canonical investigation UUID."),
    ]
    detection_event_id: Annotated[
        StrictUUID,
        Field(..., description="Canonical originating detection event UUID."),
    ]
    correlation_id: Annotated[
        StrictUUID,
        Field(
            ...,
            description="Canonical distributed correlation UUID matching detection_event.",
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
            max_length=MAX_TOUCHED_ENDPOINTS_CARDINALITY,
            description=(
                "Non-empty list of concrete assets touched during investigation "
                "(1..500 endpoints)."
            ),
        ),
    ]
    mitre_attack_techniques: Annotated[
        list[StrictMitreTechnique],
        Field(
            default_factory=list,
            max_length=MAX_MITRE_TECHNIQUES_CARDINALITY,
            description=(
                "Correlated MITRE ATT&CK technique IDs (max 100 items, format Txxxx[.xxx])."
            ),
        ),
    ]
    evidence_summary: Annotated[
        dict[str, Any],
        Field(
            ...,
            min_length=1,
            description=(
                "Non-empty structured investigation evidence summary "
                "(max depth 5, max 100 keys, max 256 KiB JSON)."
            ),
        ),
    ]
    investigated_at: Annotated[
        StrictUTCTimestamp | None,
        Field(
            default=None,
            description=(
                "Optional timezone-aware ISO-8601 UTC timestamp when investigation completed."
            ),
        ),
    ]

    @field_validator("evidence_summary", mode="before")
    @classmethod
    def validate_evidence_summary(cls, v: Any) -> dict[str, Any]:
        return validate_bounded_dict(
            v, field_name="evidence_summary", require_non_empty=True
        )

    @model_validator(mode="after")
    def validate_endpoint_count_consistency(self) -> V1InvestigationResult:
        if self.telemetry.endpoints_touched < len(self.touched_endpoints_detail):
            raise ValueError(
                "Field 'telemetry.endpoints_touched' "
                f"({self.telemetry.endpoints_touched}) cannot be less than the number of "
                f"itemized touched_endpoints_detail ({len(self.touched_endpoints_detail)})."
            )
        return self


class V1RiskAssessmentRequest(BaseModel):
    """
    Strict V1 ingestion contract for POST /v1/risk-assessments.

    Rejects unknown fields (extra='forbid') and requires explicit detection_event
    and investigation_result payloads without synthetic defaults.
    """

    model_config = ConfigDict(extra="forbid")

    source_ip: Annotated[
        StrictIPAddress | None,
        Field(
            default=None,
            description=(
                "Optional top-level source IPv4/IPv6 host address when omitted from "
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


class V1RiskAssessmentOverrideRequest(BaseModel):
    """Strict V1 schema for analyst score overrides with explicit bounds and text hygiene."""

    model_config = ConfigDict(extra="forbid")

    override_score: Annotated[
        float,
        Field(
            ...,
            ge=0.0,
            le=100.0,
            description="Analyst override risk score in [0.0, 100.0].",
        ),
    ]
    override_rating: Annotated[
        RiskCategory,
        Field(..., description="Analyst override categorical risk rating."),
    ]
    justification: Annotated[
        str,
        Field(
            ..., description="Mandatory analyst audit justification (10..2000 chars)."
        ),
    ]
    ticket_reference: Annotated[
        StrictExternalId | None,
        Field(default=None, description="Optional incident/ticket reference ID."),
    ]

    @field_validator("override_score", mode="before")
    @classmethod
    def validate_override_score(cls, v: Any) -> float:
        num = _ensure_strict_finite_number(v, field_name="override_score")
        if not (0.0 <= num <= 100.0):
            raise ValueError(
                f"Field 'override_score' must lie strictly within [0.0, 100.0], got {num}."
            )
        return num

    @field_validator("justification", mode="before")
    @classmethod
    def validate_justification(cls, v: Any) -> str:
        return validate_clean_text(
            v,
            field_name="justification",
            min_length=10,
            max_length=MAX_FREE_TEXT_LENGTH,
        )


class V1ContainmentActionRequest(BaseModel):
    """
    Strict V1 request contract for recording an asynchronous containment handoff.

    V1 is strictly a risk assessment and handoff control plane: submitting this
    request records an audit trail entry and returns a queued acknowledgment for
    downstream SOAR/enforcement orchestrators. Actual enforcement (host isolation,
    firewall blocking, EDR quarantine, or session revocation) is NEVER executed
    synchronously during the V1 HTTP request lifecycle.
    """

    model_config = ConfigDict(extra="forbid")

    action: Annotated[
        StrictExternalId,
        Field(
            ...,
            description=(
                "Requested downstream containment action identifier "
                "(e.g. ISOLATE_HOST, BLOCK_IP, REVOKE_SESSION). Recorded for "
                "asynchronous SOAR handoff only; not executed in V1."
            ),
        ),
    ]
    target_host: Annotated[
        StrictHostname | None,
        Field(
            default=None,
            description="Optional RFC-1123 target hostname included in the downstream handoff payload.",
        ),
    ]
    reason: Annotated[
        str | None,
        Field(
            default=None,
            description="Optional analyst justification/rationale for the queued handoff (1..2000 chars).",
        ),
    ]
    ticket_reference: Annotated[
        StrictExternalId | None,
        Field(
            default=None,
            description="Optional SOC ticket or case reference identifier.",
        ),
    ]

    @field_validator("reason", mode="before")
    @classmethod
    def validate_reason(cls, v: Any) -> str | None:
        if v is None:
            return None
        return validate_clean_text(
            v, field_name="reason", min_length=1, max_length=MAX_FREE_TEXT_LENGTH
        )


class V1ContainmentActionResponse(BaseModel):
    """
    Strict V1 queued-acknowledgment contract returned by
    POST /v1/risk-assessments/{assessment_id}/actions/contain.

    Explicitly signals that V1 operates strictly as a handoff control plane:
    `status` is fixed to `QUEUED_FOR_CONTAINMENT`, `enforcement_executed` is
    fixed to `False`, and `execution_mode` is fixed to `ASYNC_HANDOFF_ONLY`.
    Actual enforcement occurs asynchronously in external downstream responders
    outside the V1 API request lifecycle.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    assessment_id: Annotated[
        UUID,
        Field(..., description="UUID of the tenant-scoped risk assessment."),
    ]
    tenant_id: Annotated[
        str,
        Field(
            ...,
            min_length=1,
            max_length=MAX_ID_LENGTH,
            description="Authenticated tenant identifier owning the assessment and handoff.",
        ),
    ]
    queue_reference_id: Annotated[
        UUID,
        Field(
            ...,
            description="Unique tracking UUID for the recorded queued containment handoff.",
        ),
    ]
    action_type: Annotated[
        StrictExternalId,
        Field(
            ...,
            description=(
                "Requested downstream containment action type (e.g. ISOLATE_HOST, "
                "BLOCK_IP, REVOKE_SESSION) queued for external orchestration."
            ),
        ),
    ]
    status: Annotated[
        Literal["QUEUED_FOR_CONTAINMENT"],
        Field(
            default="QUEUED_FOR_CONTAINMENT",
            description=(
                "Immutable queued acknowledgment state. V1 never marks an action "
                "as CONTAINED or EXECUTED because enforcement happens asynchronously "
                "outside the V1 request lifecycle."
            ),
        ),
    ] = "QUEUED_FOR_CONTAINMENT"
    enforcement_executed: Annotated[
        Literal[False],
        Field(
            default=False,
            description=(
                "Always False in V1: confirms zero synchronous enforcement "
                "(firewall blocks, host isolation, EDR quarantine, or IAM revocation) "
                "was executed by this API endpoint."
            ),
        ),
    ] = False
    execution_mode: Annotated[
        Literal["ASYNC_HANDOFF_ONLY"],
        Field(
            default="ASYNC_HANDOFF_ONLY",
            description=(
                "Always ASYNC_HANDOFF_ONLY: denotes that V1 only records and "
                "acknowledges the handoff for external downstream responders."
            ),
        ),
    ] = "ASYNC_HANDOFF_ONLY"
    queued_at: Annotated[
        datetime,
        Field(
            ...,
            description="Timezone-aware UTC ISO-8601 timestamp when the handoff was queued.",
        ),
    ]
    message: Annotated[
        str,
        Field(
            ...,
            min_length=1,
            max_length=MAX_FREE_TEXT_LENGTH,
            description=(
                "Human-readable acknowledgment clarifying the request has been queued "
                "for downstream SOAR/enforcement orchestration and was NOT executed in V1."
            ),
        ),
    ]

    @field_validator("queued_at")
    @classmethod
    def ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            return v.replace(tzinfo=UTC)
        return v.astimezone(UTC)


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
