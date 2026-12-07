"""
Integration tests for the V1 Risk Assessment endpoint (`POST /v1/risk-assessments`).

Exercises the full FastAPI ASGI stack (HTTP body-size middleware, authentication,
Pydantic v2 boundary validation, explicit V1 adapters, DeterministicRiskScoringKernel,
DynamicRiskCategoryResolver, ScoringInvariantVerifier, Redis idempotency caching,
and V1 response serialization) using lightweight in-process async DB and Redis doubles.
"""

from __future__ import annotations

import json
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from typing import Any, Self
from uuid import UUID, uuid4

import jwt
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.core.config import settings
from app.core.database import get_db_session
from app.core.redis import get_redis_client
from app.db.models.assessment import RiskAssessmentModel
from app.db.models.audit import AuditLogModel
from app.db.models.idempotency import IdempotencyRecordModel
from app.db.models.policy import PolicyModel
from app.domain.models.enums import (
    DetectionSeverity,
    DetectionSourceType,
    EndpointClass,
    RiskCategory,
)
from app.domain.models.policy import RiskPolicy
from app.main import MAX_REQUEST_BODY_BYTES, app


class _FakeScalarResult:
    def __init__(self, first_obj: Any = None, scalar_val: Any = 0) -> None:
        self._first = first_obj
        self._scalar = scalar_val

    def scalars(self) -> Self:
        return self

    def first(self) -> Any:
        return self._first

    def scalar_one(self) -> Any:
        return self._scalar


class _InMemoryAsyncSession:
    """Minimal AsyncSession double serving the active baseline PolicyModel."""

    def __init__(self, policy_model: PolicyModel) -> None:
        self.policy_model = policy_model
        self.added: list[Any] = []

    async def execute(self, statement: Any) -> _FakeScalarResult:
        stmt_text = str(statement)
        if "FROM policies" in stmt_text:
            return _FakeScalarResult(first_obj=self.policy_model)
        if "FROM idempotency_records" in stmt_text:
            records = [o for o in self.added if isinstance(o, IdempotencyRecordModel)]
            from tests.security.test_tenant_isolation import _eval_sql_expr

            whereclause = getattr(statement, "whereclause", None)
            matched = [r for r in records if _eval_sql_expr(whereclause, r)]
            return _FakeScalarResult(first_obj=matched[0] if matched else None)
        if "FROM risk_assessments" in stmt_text and "count(" not in stmt_text.lower():
            assessments = [o for o in self.added if isinstance(o, RiskAssessmentModel)]
            if assessments:
                return _FakeScalarResult(first_obj=assessments[-1])
        return _FakeScalarResult(scalar_val=0)

    def add(self, instance: Any) -> None:
        self.added.append(instance)

    def add_all(self, instances: list[Any]) -> None:
        self.added.extend(instances)

    async def flush(self) -> None:
        now = datetime.now(UTC)
        for obj in self.added:
            if isinstance(obj, RiskAssessmentModel) and obj.created_at is None:
                obj.created_at = now

    async def commit(self) -> None:
        pass

    async def rollback(self) -> None:
        pass


class _FakePipeline:
    def __init__(self, redis_store: _InMemoryAsyncRedis) -> None:
        self._store = redis_store
        self._ops: list[tuple[str, str]] = []

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc: object) -> bool:
        return False

    def zremrangebyscore(self, key: str, min_score: Any, max_score: Any) -> None:
        self._ops.append(("zremrangebyscore", key))

    def zcard(self, key: str) -> None:
        self._ops.append(("zcard", key))

    async def execute(self) -> list[int]:
        results: list[int] = []
        for op, key in self._ops:
            if op == "zremrangebyscore":
                results.append(0)
            elif op == "zcard":
                results.append(self._store.zset_counts.get(key, 0))
        return results


class _InMemoryAsyncRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.zset_counts: dict[str, int] = {}

    async def set(
        self,
        key: str,
        value: str,
        ex: int | None = None,
        nx: bool = False,
    ) -> bool:
        if nx and key in self.kv:
            return False
        self.kv[key] = value
        return True

    async def get(self, key: str) -> str | None:
        return self.kv.get(key)

    async def delete(self, key: str) -> int:
        return 1 if self.kv.pop(key, None) is not None else 0

    def pipeline(self, transaction: bool = True) -> _FakePipeline:
        return _FakePipeline(self)


def _build_seed_policy_model() -> PolicyModel:
    domain_policy = RiskPolicy.create_spec_default(version="risk-policy-2026-01")
    return PolicyModel(
        policy_id=domain_policy.policy_id,
        name=domain_policy.name,
        version=domain_policy.version,
        description=domain_policy.description,
        is_active=True,
        weight_behavior=domain_policy.weights.behavior,
        weight_frequency=domain_policy.weights.frequency,
        weight_sensitivity=domain_policy.weights.sensitivity,
        weight_history=domain_policy.weights.history,
        thresholds_config=domain_policy.thresholds.to_dict(),
        endpoint_class_weights={
            ep.value: float(wt)
            for ep, wt in domain_policy.endpoint_class_weights.items()
        },
        metadata_info={"seeded_by": "test_v1_risk_endpoint"},
        created_by="system:test",
        created_at=domain_policy.created_at,
        updated_at=domain_policy.updated_at,
    )


def _v1_payload(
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
                "rule_id": "RULE-V1-INT-001",
                "rule_name": "Credential Dumping Activity",
                "source_ip": "1.2.3.4",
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
                    "is_compromised": True,
                }
            ],
            "evidence_summary": {
                "corroborated_events": 17,
                "source_artifact": "edr-process-lineage",
            },
        },
    }


@pytest.fixture
def fake_db_session() -> _InMemoryAsyncSession:
    return _InMemoryAsyncSession(_build_seed_policy_model())


@pytest_asyncio.fixture
async def v1_client(
    fake_db_session: _InMemoryAsyncSession,
) -> AsyncGenerator[AsyncClient, None]:
    redis_client = _InMemoryAsyncRedis()

    async def _override_db() -> AsyncGenerator[_InMemoryAsyncSession, None]:
        yield fake_db_session

    async def _override_redis() -> AsyncGenerator[_InMemoryAsyncRedis, None]:
        yield redis_client

    previous = app.dependency_overrides.copy()
    app.dependency_overrides[get_db_session] = _override_db
    app.dependency_overrides[get_redis_client] = _override_redis

    now = datetime.now(UTC)
    token = jwt.encode(
        {
            "sub": "00000000-0000-0000-0000-000000000001",
            "preferred_username": "v1_tester",
            "tenant_id": "tenant-default",
            "roles": ["ROLE_SECURITY_ADMIN", "ROLE_SOC_LEAD"],
            "scope": (
                "assessments:read assessments:write "
                "assessments:override assessments:contain"
            ),
            "iat": int(now.timestamp()),
            "exp": int(now.timestamp()) + 3600,
        },
        settings.security.JWT_SECRET_KEY.get_secret_value(),
        algorithm=settings.security.JWT_ALGORITHM,
    )

    transport = ASGITransport(app=app)
    try:
        async with AsyncClient(
            transport=transport,
            base_url="http://testserver",
            headers={"Authorization": f"Bearer {token}"},
        ) as client:
            yield client
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous)


@pytest.mark.asyncio
class TestV1RiskAssessmentEndpointContract:
    """End-to-end V1 endpoint validation, scoring, and response contract checks."""

    async def test_valid_canonical_v1_payload_and_response_contract(
        self, v1_client: AsyncClient
    ) -> None:
        payload = _v1_payload(confidence=0.9)
        idemp_key = f"v1-idemp-{uuid4()}"

        resp = await v1_client.post(
            "/v1/risk-assessments",
            json=payload,
            headers={"Idempotency-Key": idemp_key},
        )
        assert resp.status_code == 201, resp.text
        data = resp.json()

        expected_keys = {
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
        assert set(data.keys()) == expected_keys
        assert data["source_ip"] == "1.2.3.4"
        assert data["risk_score"] == 83.5
        assert data["rating"] == RiskCategory.HIGH.value
        assert data["components"] == {
            "behavior": 90.0,
            "frequency": 85.0,
            "sensitivity": 80.0,
            "history": 60.0,
        }
        assert set(data["applied_policy"].keys()) == {
            "policy_id",
            "version",
            "weights",
            "thresholds",
        }
        assert data["applied_policy"]["version"] == "risk-policy-2026-01"

        # Ensure internal-only domain/ORM attributes never leak
        for internal_field in (
            "status",
            "explanation_id",
            "evidence_keys",
            "computed_at",
            "detection_event_id",
            "components_snapshot",
            "applied_policy_snapshot",
            "override_score",
        ):
            assert internal_field not in data

        # Idempotent replay returns HTTP 200 with identical V1 contract
        replay = await v1_client.post(
            "/v1/risk-assessments",
            json=payload,
            headers={"Idempotency-Key": idemp_key},
        )
        assert replay.status_code == 200
        assert replay.json() == data

    @pytest.mark.parametrize("boundary_conf", [0.0, 0.5, 1.0])
    async def test_confidence_boundary_values_pass(
        self, v1_client: AsyncClient, boundary_conf: float
    ) -> None:
        resp = await v1_client.post(
            "/v1/risk-assessments",
            json=_v1_payload(confidence=boundary_conf),
            headers={"Idempotency-Key": f"v1-bound-{uuid4()}"},
        )
        assert resp.status_code == 201, resp.text
        assert resp.json()["components"]["behavior"] == round(boundary_conf * 100.0, 1)

    async def test_explicit_percentage_discriminator_converts_cleanly(
        self, v1_client: AsyncClient
    ) -> None:
        resp = await v1_client.post(
            "/v1/risk-assessments",
            json=_v1_payload(confidence=90.0, confidence_unit="percentage"),
            headers={"Idempotency-Key": f"v1-pct-{uuid4()}"},
        )
        assert resp.status_code == 201, resp.text
        assert resp.json()["risk_score"] == 83.5
        assert resp.json()["components"]["behavior"] == 90.0

    @pytest.mark.parametrize(
        "invalid_conf",
        [-0.01, -1.0, 1.0001, 85.0, 100.0, 150.0, True, False, "high"],
    )
    async def test_rejects_out_of_range_ambiguous_and_coerced_confidence_with_422(
        self, v1_client: AsyncClient, invalid_conf: Any
    ) -> None:
        resp = await v1_client.post(
            "/v1/risk-assessments",
            json=_v1_payload(confidence=invalid_conf),
            headers={"Idempotency-Key": f"v1-bad-{uuid4()}"},
        )
        assert resp.status_code == 422, (
            f"Expected HTTP 422 for confidence={invalid_conf!r}, got {resp.status_code}: {resp.text}"
        )

    @pytest.mark.parametrize("non_finite_val", [float("nan"), float("inf")])
    async def test_rejects_non_finite_confidence_with_422(
        self, v1_client: AsyncClient, non_finite_val: float
    ) -> None:
        raw_body = json.dumps(
            _v1_payload(confidence=non_finite_val),
            allow_nan=True,
        ).encode("utf-8")
        resp = await v1_client.post(
            "/v1/risk-assessments",
            content=raw_body,
            headers={
                "Content-Type": "application/json",
                "Idempotency-Key": f"v1-nan-{uuid4()}",
            },
        )
        assert resp.status_code == 422, resp.text

    async def test_rejects_unknown_extra_fields_with_422(
        self, v1_client: AsyncClient
    ) -> None:
        payload = _v1_payload(confidence=0.9)
        payload["unexpected_extra"] = "reject-me"

        resp = await v1_client.post(
            "/v1/risk-assessments",
            json=payload,
            headers={"Idempotency-Key": f"v1-extra-{uuid4()}"},
        )
        assert resp.status_code == 422

    async def test_rejects_mismatched_correlation_id_with_422(
        self, v1_client: AsyncClient
    ) -> None:
        payload = _v1_payload(confidence=0.9)
        payload["investigation_result"]["correlation_id"] = str(uuid4())

        resp = await v1_client.post(
            "/v1/risk-assessments",
            json=payload,
            headers={"Idempotency-Key": f"v1-corr-{uuid4()}"},
        )
        assert resp.status_code == 422
        body = resp.json()
        assert body["error_code"] == "V1_ADAPTER_VALIDATION_ERROR"
        assert body["context"]["field"] == "investigation_result.correlation_id"

    async def test_rejects_missing_source_ip_with_422(
        self, v1_client: AsyncClient
    ) -> None:
        payload = _v1_payload(confidence=0.9)
        del payload["detection_event"]["context"]["source_ip"]

        resp = await v1_client.post(
            "/v1/risk-assessments",
            json=payload,
            headers={"Idempotency-Key": f"v1-ip-{uuid4()}"},
        )
        assert resp.status_code == 422
        body = resp.json()
        assert body["error_code"] == "V1_ADAPTER_VALIDATION_ERROR"
        assert body["context"]["field"] == "detection_event.context.source_ip"

    async def test_rejects_missing_investigation_result_without_persisting(
        self, v1_client: AsyncClient, fake_db_session: _InMemoryAsyncSession
    ) -> None:
        payload = _v1_payload(confidence=0.9)
        del payload["investigation_result"]

        resp = await v1_client.post(
            "/v1/risk-assessments",
            json=payload,
            headers={"Idempotency-Key": f"v1-no-inv-{uuid4()}"},
        )
        assert resp.status_code == 422, resp.text
        assert resp.json()["error_code"] == "INSUFFICIENT_EVIDENCE"
        assert not [
            obj for obj in fake_db_session.added if isinstance(obj, RiskAssessmentModel)
        ]

    async def test_rejects_null_investigation_result_without_persisting(
        self, v1_client: AsyncClient, fake_db_session: _InMemoryAsyncSession
    ) -> None:
        payload = _v1_payload(confidence=0.9)
        payload["investigation_result"] = None

        resp = await v1_client.post(
            "/v1/risk-assessments",
            json=payload,
            headers={"Idempotency-Key": f"v1-null-inv-{uuid4()}"},
        )
        assert resp.status_code == 422, resp.text
        assert resp.json()["error_code"] == "INSUFFICIENT_EVIDENCE"
        assert not [
            obj for obj in fake_db_session.added if isinstance(obj, RiskAssessmentModel)
        ]

    async def test_rejects_empty_touched_endpoints_without_persisting(
        self, v1_client: AsyncClient, fake_db_session: _InMemoryAsyncSession
    ) -> None:
        payload = _v1_payload(confidence=0.9)
        payload["investigation_result"]["touched_endpoints_detail"] = []

        resp = await v1_client.post(
            "/v1/risk-assessments",
            json=payload,
            headers={"Idempotency-Key": f"v1-empty-eps-{uuid4()}"},
        )
        assert resp.status_code == 422, resp.text
        assert resp.json()["error_code"] == "INSUFFICIENT_EVIDENCE"
        assert not [
            obj for obj in fake_db_session.added if isinstance(obj, RiskAssessmentModel)
        ]

    @pytest.mark.parametrize("bad_event_freq", [0, -1])
    async def test_rejects_non_positive_event_frequency_without_persisting(
        self,
        v1_client: AsyncClient,
        fake_db_session: _InMemoryAsyncSession,
        bad_event_freq: int,
    ) -> None:
        payload = _v1_payload(confidence=0.9)
        payload["investigation_result"]["telemetry"]["event_frequency"] = bad_event_freq

        resp = await v1_client.post(
            "/v1/risk-assessments",
            json=payload,
            headers={"Idempotency-Key": f"v1-freq-{uuid4()}"},
        )
        assert resp.status_code == 422, resp.text
        assert resp.json()["error_code"] == "INSUFFICIENT_EVIDENCE"
        assert not [
            obj for obj in fake_db_session.added if isinstance(obj, RiskAssessmentModel)
        ]

    async def test_rejects_empty_evidence_summary_without_persisting(
        self, v1_client: AsyncClient, fake_db_session: _InMemoryAsyncSession
    ) -> None:
        payload = _v1_payload(confidence=0.9)
        payload["investigation_result"]["evidence_summary"] = {}

        resp = await v1_client.post(
            "/v1/risk-assessments",
            json=payload,
            headers={"Idempotency-Key": f"v1-empty-evid-{uuid4()}"},
        )
        assert resp.status_code == 422, resp.text
        assert resp.json()["error_code"] == "INSUFFICIENT_EVIDENCE"
        assert not [
            obj for obj in fake_db_session.added if isinstance(obj, RiskAssessmentModel)
        ]

    async def test_rejects_omitted_endpoint_class_without_persisting(
        self, v1_client: AsyncClient, fake_db_session: _InMemoryAsyncSession
    ) -> None:
        payload = _v1_payload(confidence=0.9)
        del payload["investigation_result"]["telemetry"]["endpoint_class"]

        resp = await v1_client.post(
            "/v1/risk-assessments",
            json=payload,
            headers={"Idempotency-Key": f"v1-no-epclass-{uuid4()}"},
        )
        assert resp.status_code == 422, resp.text
        assert resp.json()["error_code"] == "INSUFFICIENT_EVIDENCE"
        assert not [
            obj for obj in fake_db_session.added if isinstance(obj, RiskAssessmentModel)
        ]

    @pytest.mark.parametrize("bad_ip", ["999.1.1.1", "10.0.0.1/24", "not-an-ip"])
    async def test_rejects_invalid_ip_addresses_with_422(
        self,
        v1_client: AsyncClient,
        fake_db_session: _InMemoryAsyncSession,
        bad_ip: str,
    ) -> None:
        payload = _v1_payload(confidence=0.9)
        payload["detection_event"]["context"]["source_ip"] = bad_ip

        resp = await v1_client.post(
            "/v1/risk-assessments",
            json=payload,
            headers={"Idempotency-Key": f"v1-bad-ip-{uuid4()}"},
        )
        assert resp.status_code == 422, resp.text
        assert not [
            obj for obj in fake_db_session.added if isinstance(obj, RiskAssessmentModel)
        ]

    @pytest.mark.parametrize(
        "bad_ts",
        [
            "2026-12-07T10:00:00",
            "2099-01-01T00:00:00Z",
            "1990-01-01T00:00:00Z",
            1733560000,
        ],
    )
    async def test_rejects_invalid_timestamps_with_422(
        self,
        v1_client: AsyncClient,
        fake_db_session: _InMemoryAsyncSession,
        bad_ts: Any,
    ) -> None:
        payload = _v1_payload(confidence=0.9)
        payload["detection_event"]["detected_at"] = bad_ts

        resp = await v1_client.post(
            "/v1/risk-assessments",
            json=payload,
            headers={"Idempotency-Key": f"v1-bad-ts-{uuid4()}"},
        )
        assert resp.status_code == 422, resp.text
        assert not [
            obj for obj in fake_db_session.added if isinstance(obj, RiskAssessmentModel)
        ]

    @pytest.mark.parametrize("bad_header_id", ["../etc/passwd", "has space", "a" * 129])
    async def test_rejects_malformed_idempotency_key_header_with_422(
        self,
        v1_client: AsyncClient,
        fake_db_session: _InMemoryAsyncSession,
        bad_header_id: str,
    ) -> None:
        resp = await v1_client.post(
            "/v1/risk-assessments",
            json=_v1_payload(confidence=0.9),
            headers={"Idempotency-Key": bad_header_id},
        )
        assert resp.status_code == 422, resp.text
        assert not [
            obj for obj in fake_db_session.added if isinstance(obj, RiskAssessmentModel)
        ]

    async def test_rejects_malformed_policy_version_query_param_with_422(
        self,
        v1_client: AsyncClient,
        fake_db_session: _InMemoryAsyncSession,
    ) -> None:
        resp = await v1_client.post(
            "/v1/risk-assessments?policy_version=../evil",
            json=_v1_payload(confidence=0.9),
            headers={"Idempotency-Key": f"v1-bad-pol-{uuid4()}"},
        )
        assert resp.status_code == 422, resp.text
        assert not [
            obj for obj in fake_db_session.added if isinstance(obj, RiskAssessmentModel)
        ]

    @pytest.mark.parametrize(
        "bad_path_id", ["not-a-uuid", str(uuid4()).replace("-", "")]
    )
    async def test_rejects_malformed_assessment_id_path_params_with_422(
        self,
        v1_client: AsyncClient,
        bad_path_id: str,
    ) -> None:
        get_resp = await v1_client.get(f"/v1/risk-assessments/{bad_path_id}")
        assert get_resp.status_code == 422

        contain_resp = await v1_client.post(
            f"/v1/risk-assessments/{bad_path_id}/actions/contain",
            json={"action": "ISOLATE_HOST"},
        )
        assert contain_resp.status_code == 422

    async def test_rejects_strict_override_and_containment_violations_with_422(
        self, v1_client: AsyncClient, fake_db_session: _InMemoryAsyncSession
    ) -> None:
        create_resp = await v1_client.post(
            "/v1/risk-assessments",
            json=_v1_payload(confidence=0.9),
            headers={"Idempotency-Key": f"v1-strict-ctl-{uuid4()}"},
        )
        assert create_resp.status_code == 201
        valid_id = create_resp.json()["assessment_id"]

        bad_override = await v1_client.post(
            f"/v1/risk-assessments/{valid_id}/override",
            json={
                "override_score": True,
                "override_rating": "LOW",
                "justification": "Valid length justification text.",
            },
        )
        assert bad_override.status_code == 422

        bad_contain = await v1_client.post(
            f"/v1/risk-assessments/{valid_id}/actions/contain",
            json={"action": "ISOLATE_HOST", "unexpected_field": "forbid"},
        )
        assert bad_contain.status_code == 422

        good_contain = await v1_client.post(
            f"/v1/risk-assessments/{valid_id}/actions/contain",
            json={
                "action": "ISOLATE_HOST",
                "target_host": "srv-db-01.corp.internal",
                "reason": "Credential dumping detected on database host.",
            },
        )
        assert good_contain.status_code == 202
        body = good_contain.json()
        assert body["assessment_id"] == valid_id
        assert body["tenant_id"] == "tenant-default"
        assert body["action_type"] == "ISOLATE_HOST"
        assert body["status"] == "QUEUED_FOR_CONTAINMENT"
        assert body["enforcement_executed"] is False
        assert body["execution_mode"] == "ASYNC_HANDOFF_ONLY"
        assert UUID(body["queue_reference_id"])
        assert body["queued_at"]
        assert "queued" in body["message"].lower()
        assert "no containment enforcement" in body["message"].lower()

        assessment_row = next(
            o for o in fake_db_session.added if isinstance(o, RiskAssessmentModel)
        )
        assert assessment_row.containment_status == "QUEUED_FOR_CONTAINMENT"
        assert (
            str(assessment_row.containment_queue_reference_id)
            == (body["queue_reference_id"])
        )

        audit_row = next(
            o
            for o in fake_db_session.added
            if isinstance(o, AuditLogModel) and o.action == "CONTAINMENT_HANDOFF_QUEUED"
        )
        assert audit_row.action == "CONTAINMENT_HANDOFF_QUEUED"
        assert audit_row.details["enforcement_executed"] is False
        assert audit_row.details["execution_mode"] == "ASYNC_HANDOFF_ONLY"

    async def test_rejects_oversized_http_payload_with_413(
        self, v1_client: AsyncClient, fake_db_session: _InMemoryAsyncSession
    ) -> None:
        oversized_raw = b"{" + (b'"k":"' + b"x" * MAX_REQUEST_BODY_BYTES + b'"}')
        resp = await v1_client.post(
            "/v1/risk-assessments",
            content=oversized_raw,
            headers={
                "Content-Type": "application/json",
                "Idempotency-Key": f"v1-413-{uuid4()}",
            },
        )
        assert resp.status_code == 413, resp.text
        assert resp.json()["error_code"] == "PAYLOAD_TOO_LARGE"
        assert not [
            obj for obj in fake_db_session.added if isinstance(obj, RiskAssessmentModel)
        ]
