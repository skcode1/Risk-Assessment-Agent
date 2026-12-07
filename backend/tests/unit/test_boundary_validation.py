"""
Unit verification suite for strict V1 Integration Boundary Validation.

Tests every reusable validator and inbound V1 schema independently and
through `V1RiskAssessmentRequest`:
1. Unknown top-level and nested fields (`extra="forbid"`).
2. Identifiers (`event_id`, `correlation_id`, `rule_id`, `Idempotency-Key`,
   `policy_id`, `assessment_id`) — canonical UUIDs & allowlist `^[A-Za-z0-9._:-]+$`.
3. Timestamps (`detected_at`, `investigated_at`) — timezone-aware ISO-8601,
   clock-skew and pre-2000 bounds, rejection of naive/numeric/boolean values.
4. Confidence, scores, and telemetry counters — boolean/string/non-finite
   rejection, positive minimums, and realistic upper ceilings.
5. Endpoint details — IPv4/IPv6 validation, RFC-1123 hostnames/endpoint IDs,
   `EndpointClass` enum enforcement, and `endpoints_touched >= len(touched_endpoints_detail)`.
6. Collection & dictionary caps — max depth, max keys, max key length,
   max string leaf length, max JSON size, MITRE ID format, control chars,
   and whitespace-only strings.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.api.v1.schemas import (
    MAX_DICT_DEPTH,
    MAX_DICT_KEY_LENGTH,
    MAX_DICT_KEYS,
    MAX_DICT_STRING_VALUE_LENGTH,
    MAX_ENDPOINTS_TOUCHED,
    MAX_EVENT_FREQUENCY,
    MAX_FREE_TEXT_LENGTH,
    MAX_MITRE_TECHNIQUES_CARDINALITY,
    MAX_TOUCHED_ENDPOINTS_CARDINALITY,
    V1ContainmentActionRequest,
    V1RiskAssessmentOverrideRequest,
    V1RiskAssessmentRequest,
    validate_bounded_dict,
    validate_clean_text,
    validate_external_id,
    validate_iso8601_utc_timestamp,
    validate_mitre_technique,
    validate_rfc1123_hostname,
    validate_strict_ip_address,
    validate_strict_uuid,
)
from app.domain.models.enums import (
    DetectionSeverity,
    DetectionSourceType,
    EndpointClass,
    RiskCategory,
)


def _valid_v1_request_dict() -> dict[str, Any]:
    event_id = str(uuid4())
    correlation_id = str(uuid4())
    now_iso = datetime.now(UTC).isoformat()
    return {
        "detection_event": {
            "event_id": event_id,
            "correlation_id": correlation_id,
            "source_type": DetectionSourceType.EDR.value,
            "severity": DetectionSeverity.HIGH.value,
            "detected_at": now_iso,
            "metrics": {
                "confidence": 0.9,
                "fidelity": 1.0,
                "rule_accuracy_hint": 95.0,
            },
            "context": {
                "rule_id": "RULE-BOUNDARY-001",
                "rule_name": "Credential Dumping Activity",
                "technique_id": "T1003.001",
                "source_ip": "192.0.2.10",
                "destination_ip": "2001:db8::1",
                "hostname": "srv-app-01.corp.internal",
                "username": "svc_secops",
                "raw_payload": {"process": "lsass.exe"},
            },
        },
        "investigation_result": {
            "detection_event_id": event_id,
            "correlation_id": correlation_id,
            "investigated_at": now_iso,
            "telemetry": {
                "event_frequency": 17,
                "endpoints_touched": 2,
                "endpoint_class": EndpointClass.DATABASE_SERVER.value,
                "historical_incident_count": 3,
                "severity_hint": 80.0,
            },
            "touched_endpoints_detail": [
                {
                    "endpoint_id": "srv-db-prod-01.corp.internal",
                    "endpoint_class": EndpointClass.DATABASE_SERVER.value,
                    "ip_address": "10.0.1.20",
                    "is_compromised": True,
                }
            ],
            "mitre_attack_techniques": ["T1003.001", "T1078"],
            "evidence_summary": {"corroborated_events": 17},
        },
    }


class TestUnknownFieldsAndTypeCoercion:
    """Verify `extra='forbid'` and rejection of implicit type coercions."""

    def test_valid_baseline_request_passes(self) -> None:
        req = V1RiskAssessmentRequest.model_validate(_valid_v1_request_dict())
        assert req.detection_event.context.source_ip == "192.0.2.10"

    @pytest.mark.parametrize(
        "path",
        [
            ("unknown_top",),
            ("detection_event", "unknown_nested"),
            ("detection_event", "metrics", "unknown_metric"),
            ("detection_event", "context", "unknown_ctx"),
            ("investigation_result", "unknown_inv"),
            ("investigation_result", "telemetry", "unknown_tel"),
            ("investigation_result", "touched_endpoints_detail", 0, "unknown_ep"),
        ],
    )
    def test_rejects_unknown_fields_at_every_nesting_level(
        self, path: tuple[str | int, ...]
    ) -> None:
        payload = _valid_v1_request_dict()
        cursor: Any = payload
        for key in path[:-1]:
            cursor = cursor[key]
        cursor[path[-1]] = "unexpected"

        with pytest.raises(ValidationError):
            V1RiskAssessmentRequest.model_validate(payload)

    @pytest.mark.parametrize("bad_bool", [True, False])
    def test_rejects_booleans_on_numeric_fields(self, bad_bool: bool) -> None:
        p1 = _valid_v1_request_dict()
        p1["detection_event"]["metrics"]["confidence"] = bad_bool
        with pytest.raises(ValidationError):
            V1RiskAssessmentRequest.model_validate(p1)

        p2 = _valid_v1_request_dict()
        p2["investigation_result"]["telemetry"]["event_frequency"] = bad_bool
        with pytest.raises(ValidationError):
            V1RiskAssessmentRequest.model_validate(p2)

        p3 = _valid_v1_request_dict()
        p3["investigation_result"]["telemetry"]["endpoints_touched"] = bad_bool
        with pytest.raises(ValidationError):
            V1RiskAssessmentRequest.model_validate(p3)

    @pytest.mark.parametrize("bad_text", ["   ", "\t\n", "abc\x00def", "line\nbreak"])
    def test_rejects_whitespace_only_and_control_chars(self, bad_text: str) -> None:
        with pytest.raises(ValueError):
            validate_clean_text(bad_text, field_name="test")

        payload = _valid_v1_request_dict()
        payload["detection_event"]["context"]["rule_name"] = bad_text
        with pytest.raises(ValidationError):
            V1RiskAssessmentRequest.model_validate(payload)


class TestIdentifierValidators:
    """Verify canonical UUID and allowlist external ID validation."""

    @pytest.mark.parametrize(
        "bad_uuid",
        [
            "",
            "   ",
            "not-a-uuid",
            "../etc/passwd",
            str(uuid4()).replace("-", ""),
            f"{{{uuid4()}}}",
            f" {uuid4()}",
        ],
    )
    def test_rejects_malformed_or_non_canonical_uuids(self, bad_uuid: str) -> None:
        with pytest.raises(ValueError):
            validate_strict_uuid(bad_uuid)

        payload = _valid_v1_request_dict()
        payload["detection_event"]["correlation_id"] = bad_uuid
        with pytest.raises(ValidationError):
            V1RiskAssessmentRequest.model_validate(payload)

    @pytest.mark.parametrize(
        "bad_ext_id",
        [
            "",
            "   ",
            " leading-space",
            "trailing-space ",
            "../traversal",
            "bad/slash",
            "bad space",
            "bad$char",
            "x" * 129,
            "ctrl\x00id",
        ],
    )
    def test_rejects_malformed_external_ids(self, bad_ext_id: str) -> None:
        with pytest.raises(ValueError):
            validate_external_id(bad_ext_id)

        payload = _valid_v1_request_dict()
        payload["detection_event"]["context"]["rule_id"] = bad_ext_id
        with pytest.raises(ValidationError):
            V1RiskAssessmentRequest.model_validate(payload)

    def test_accepts_valid_external_ids(self) -> None:
        assert validate_external_id("RULE-01_prod:v2.1") == "RULE-01_prod:v2.1"


class TestTimestampValidators:
    """Verify timezone-aware ISO-8601 parsing and temporal bounds."""

    def test_accepts_valid_utc_and_offset_timestamps(self) -> None:
        now = datetime.now(UTC)
        assert validate_iso8601_utc_timestamp(now.isoformat()).tzinfo == UTC
        assert validate_iso8601_utc_timestamp("2026-06-01T12:00:00+05:30").tzinfo == UTC

    @pytest.mark.parametrize(
        "bad_ts",
        [
            "2026-12-07T10:00:00",  # naive datetime
            "2026-12-07",  # date-only without time
            "not-a-date",
            "2099-01-01T00:00:00Z",  # far future
            (datetime.now(UTC) + timedelta(minutes=10)).isoformat(),  # > 5m skew
            "1999-12-31T23:59:59Z",  # pre-2000
            "1990-01-01T00:00:00Z",
            1733560000,  # epoch int
            1733560000.0,  # epoch float
            True,
            "",
        ],
    )
    def test_rejects_invalid_naive_ancient_future_and_epoch_timestamps(
        self, bad_ts: Any
    ) -> None:
        with pytest.raises(ValueError):
            validate_iso8601_utc_timestamp(bad_ts)

        payload = _valid_v1_request_dict()
        payload["detection_event"]["detected_at"] = bad_ts
        with pytest.raises(ValidationError):
            V1RiskAssessmentRequest.model_validate(payload)


class TestTelemetryCountsConfidenceAndEndpoints:
    """Verify numeric ceilings, IP/hostname rules, and endpoint consistency."""

    @pytest.mark.parametrize("bad_freq", [0, -5, 1.5, MAX_EVENT_FREQUENCY + 1])
    def test_rejects_out_of_bounds_or_float_event_frequency(
        self, bad_freq: Any
    ) -> None:
        payload = _valid_v1_request_dict()
        payload["investigation_result"]["telemetry"]["event_frequency"] = bad_freq
        with pytest.raises(ValidationError):
            V1RiskAssessmentRequest.model_validate(payload)

    @pytest.mark.parametrize("bad_ep_count", [0, -1, 1.5, MAX_ENDPOINTS_TOUCHED + 1])
    def test_rejects_out_of_bounds_endpoints_touched(self, bad_ep_count: Any) -> None:
        payload = _valid_v1_request_dict()
        payload["investigation_result"]["telemetry"]["endpoints_touched"] = bad_ep_count
        with pytest.raises(ValidationError):
            V1RiskAssessmentRequest.model_validate(payload)

    def test_rejects_endpoints_touched_less_than_touched_endpoints_detail(self) -> None:
        payload = _valid_v1_request_dict()
        payload["investigation_result"]["telemetry"]["endpoints_touched"] = 1
        payload["investigation_result"]["touched_endpoints_detail"].append(
            {
                "endpoint_id": "srv-db-prod-02.corp.internal",
                "endpoint_class": EndpointClass.DATABASE_SERVER.value,
                "ip_address": "10.0.1.21",
                "is_compromised": False,
            }
        )
        with pytest.raises(ValidationError, match="endpoints_touched"):
            V1RiskAssessmentRequest.model_validate(payload)

    @pytest.mark.parametrize(
        "bad_ip",
        ["999.1.1.1", "10.0.0.1/24", "not-an-ip", " 1.2.3.4", "1.2.3.4\x00", ""],
    )
    def test_rejects_invalid_ip_addresses(self, bad_ip: str) -> None:
        with pytest.raises(ValueError):
            validate_strict_ip_address(bad_ip)

        payload = _valid_v1_request_dict()
        payload["detection_event"]["context"]["source_ip"] = bad_ip
        with pytest.raises(ValidationError):
            V1RiskAssessmentRequest.model_validate(payload)

    @pytest.mark.parametrize(
        "bad_host",
        [
            "bad host!",
            "host/path",
            "-leading-dash",
            "trailing-dash-",
            "a" * 254,
            "label-" + ("x" * 60),
            " ",
        ],
    )
    def test_rejects_invalid_hostnames_and_endpoint_ids(self, bad_host: str) -> None:
        with pytest.raises(ValueError):
            validate_rfc1123_hostname(bad_host)

        payload = _valid_v1_request_dict()
        payload["investigation_result"]["touched_endpoints_detail"][0][
            "endpoint_id"
        ] = bad_host
        with pytest.raises(ValidationError):
            V1RiskAssessmentRequest.model_validate(payload)

    def test_rejects_invalid_endpoint_class(self) -> None:
        payload = _valid_v1_request_dict()
        payload["investigation_result"]["telemetry"]["endpoint_class"] = "MAINFRAME"
        with pytest.raises(ValidationError):
            V1RiskAssessmentRequest.model_validate(payload)


class TestCollectionAndDictionaryLimits:
    """Verify cardinality, MITRE pattern, nesting depth, key count, and byte caps."""

    def test_rejects_oversized_touched_endpoints_collection(self) -> None:
        payload = _valid_v1_request_dict()
        payload["investigation_result"]["telemetry"]["endpoints_touched"] = (
            MAX_TOUCHED_ENDPOINTS_CARDINALITY + 1
        )
        payload["investigation_result"]["touched_endpoints_detail"] = [
            {
                "endpoint_id": f"ep-{i}",
                "endpoint_class": EndpointClass.WORKSTATION.value,
                "is_compromised": False,
            }
            for i in range(MAX_TOUCHED_ENDPOINTS_CARDINALITY + 1)
        ]
        with pytest.raises(ValidationError):
            V1RiskAssessmentRequest.model_validate(payload)

    def test_rejects_oversized_or_invalid_mitre_techniques(self) -> None:
        with pytest.raises(ValueError):
            validate_mitre_technique("INVALID-T100")

        payload = _valid_v1_request_dict()
        payload["investigation_result"]["mitre_attack_techniques"] = [
            "T1059" for _ in range(MAX_MITRE_TECHNIQUES_CARDINALITY + 1)
        ]
        with pytest.raises(ValidationError):
            V1RiskAssessmentRequest.model_validate(payload)

    def test_rejects_excessive_dict_nesting_depth(self) -> None:
        nested: dict[str, Any] = {"leaf": "ok"}
        for i in range(MAX_DICT_DEPTH):
            nested = {f"level_{i}": nested}

        with pytest.raises(ValueError, match="nesting depth"):
            validate_bounded_dict(nested, field_name="evidence_summary")

    def test_rejects_excessive_dict_key_count_and_key_length(self) -> None:
        too_many_keys = {f"k{i}": i for i in range(MAX_DICT_KEYS + 1)}
        with pytest.raises(ValueError, match="maximum key count"):
            validate_bounded_dict(too_many_keys, field_name="raw_payload")

        long_key = {"a" * (MAX_DICT_KEY_LENGTH + 1): "val"}
        with pytest.raises(ValueError, match="key length"):
            validate_bounded_dict(long_key, field_name="raw_payload")

    def test_rejects_oversized_dict_leaf_and_json_size(self) -> None:
        oversized_leaf = {"big": "x" * (MAX_DICT_STRING_VALUE_LENGTH + 1)}
        with pytest.raises(ValueError, match="string value length"):
            validate_bounded_dict(oversized_leaf, field_name="evidence_summary")

        # 20 keys * 14,000 chars = ~280 KB > 256 KiB cap
        oversized_json = {f"k{i}": "x" * 14_000 for i in range(20)}
        with pytest.raises(ValueError, match="256 KiB"):
            validate_bounded_dict(oversized_json, field_name="evidence_summary")


class TestOverrideAndContainmentSchemas:
    """Verify strict validation on override and containment V1 request models."""

    def test_override_schema_rejects_extra_fields_bad_score_and_long_text(self) -> None:
        with pytest.raises(ValidationError):
            V1RiskAssessmentOverrideRequest(
                override_score=True,  # type: ignore[arg-type]
                override_rating=RiskCategory.LOW,
                justification="Valid justification text.",
            )

        with pytest.raises(ValidationError):
            V1RiskAssessmentOverrideRequest(
                override_score=101.0,
                override_rating=RiskCategory.LOW,
                justification="Valid justification text.",
            )

        with pytest.raises(ValidationError):
            V1RiskAssessmentOverrideRequest(
                override_score=50.0,
                override_rating=RiskCategory.MEDIUM,
                justification="x" * (MAX_FREE_TEXT_LENGTH + 1),
            )

        with pytest.raises(ValidationError):
            V1RiskAssessmentOverrideRequest(
                override_score=50.0,
                override_rating=RiskCategory.MEDIUM,
                justification="Valid justification text.",
                unexpected="forbid",  # type: ignore[call-arg]
            )

    def test_containment_schema_enforces_strict_fields(self) -> None:
        req = V1ContainmentActionRequest(
            action="ISOLATE_HOST",
            target_host="wks-01.corp.internal",
            reason="Confirmed C2 beaconing.",
            ticket_reference="SEC-1001",
        )
        assert req.action == "ISOLATE_HOST"

        with pytest.raises(ValidationError):
            V1ContainmentActionRequest(action="../bad")

        with pytest.raises(ValidationError):
            V1ContainmentActionRequest(action="ISOLATE_HOST", extra_key="nope")  # type: ignore[call-arg]
