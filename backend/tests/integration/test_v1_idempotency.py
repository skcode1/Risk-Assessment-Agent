"""
Integration tests for caller- & payload-bound idempotency on `POST /v1/risk-assessments`.

Exercises the full FastAPI ASGI stack with in-process async DB and Redis doubles
to verify all 7 end-to-end idempotency invariants:
1. Idempotent sequential retry (same caller + key + payload -> 201/200, 1 DB row).
2. Payload reuse conflict (same caller + key + different payload or query param -> 409, 1 DB row).
3. JSON key ordering / formatting invariance (shuffled keys + whitespace -> valid 200 replay).
4. Cross-caller isolation (tenant_a vs tenant_b & user_a vs user_b with identical key).
5. Transient execution failure cleanup & clean retry recovery.
6. Concurrent identical requests via `asyncio.gather` (10 requests -> 1 DB row, identical body).
7. Concurrent conflicting requests via `asyncio.gather` (1 succeeds, 1 fails with 409).
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from typing import Any, Self
from uuid import uuid4

import jwt
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.core.config import settings
from app.core.database import get_db_session
from app.core.redis import get_redis_client
from app.db.models.assessment import RiskAssessmentModel
from app.db.models.idempotency import IdempotencyRecordModel
from app.db.models.policy import PolicyModel
from app.domain.models.enums import (
    DetectionSeverity,
    DetectionSourceType,
    EndpointClass,
)
from app.domain.models.policy import RiskPolicy
from app.main import app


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


class _ConcurrentInMemoryAsyncSession:
    """AsyncSession double with optional flush delay to exercise concurrent races."""

    def __init__(self, policy_model: PolicyModel, flush_delay: float = 0.0) -> None:
        self.policy_model = policy_model
        self.flush_delay = flush_delay
        self.added: list[Any] = []
        self.fail_next_flush = False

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
        return _FakeScalarResult(scalar_val=0)

    def add(self, instance: Any) -> None:
        self.added.append(instance)

    def add_all(self, instances: list[Any]) -> None:
        self.added.extend(instances)

    async def flush(self) -> None:
        if self.flush_delay > 0:
            await asyncio.sleep(self.flush_delay)
        if self.fail_next_flush:
            self.fail_next_flush = False
            self.added.clear()
            raise RuntimeError("Simulated transient persistence failure")
        now = datetime.now(UTC)
        for obj in self.added:
            if isinstance(obj, RiskAssessmentModel) and obj.created_at is None:
                obj.created_at = now

    async def commit(self) -> None:
        pass

    async def rollback(self) -> None:
        pass

    @property
    def assessment_rows(self) -> list[RiskAssessmentModel]:
        return [o for o in self.added if isinstance(o, RiskAssessmentModel)]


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
        metadata_info={"seeded_by": "test_v1_idempotency"},
        created_by="system:test",
        created_at=domain_policy.created_at,
        updated_at=domain_policy.updated_at,
    )


def _issue_token(*, sub: str, tenant_id: str | None) -> str:
    now = datetime.now(UTC)
    claims: dict[str, Any] = {
        "sub": sub,
        "preferred_username": f"user-{sub}",
        "roles": ["ROLE_SECURITY_ADMIN"],
        "scope": "assessments:read assessments:write",
        "iat": int(now.timestamp()),
        "exp": int(now.timestamp()) + 3600,
    }
    if tenant_id is not None:
        claims["tenant_id"] = tenant_id
    return jwt.encode(
        claims,
        settings.security.JWT_SECRET_KEY.get_secret_value(),
        algorithm=settings.security.JWT_ALGORITHM,
    )


def _v1_payload(
    *, confidence: float = 0.9, event_frequency: int = 17
) -> dict[str, Any]:
    event_id = str(uuid4())
    correlation_id = str(uuid4())
    return {
        "detection_event": {
            "event_id": event_id,
            "correlation_id": correlation_id,
            "source_type": DetectionSourceType.EDR.value,
            "severity": DetectionSeverity.HIGH.value,
            "metrics": {
                "confidence": confidence,
                "fidelity": 1.0,
                "rule_accuracy_hint": 95.0,
            },
            "context": {
                "rule_id": "RULE-IDEMP-001",
                "rule_name": "Credential Dumping Activity",
                "source_ip": "1.2.3.4",
            },
        },
        "investigation_result": {
            "detection_event_id": event_id,
            "correlation_id": correlation_id,
            "telemetry": {
                "event_frequency": event_frequency,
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
                "corroborated_events": event_frequency,
                "source_artifact": "edr-process-lineage",
            },
        },
    }


@pytest.fixture
def idemp_db_session() -> _ConcurrentInMemoryAsyncSession:
    return _ConcurrentInMemoryAsyncSession(_build_seed_policy_model(), flush_delay=0.04)


@pytest.fixture
def idemp_redis() -> _InMemoryAsyncRedis:
    return _InMemoryAsyncRedis()


@pytest_asyncio.fixture
async def idemp_client(
    idemp_db_session: _ConcurrentInMemoryAsyncSession,
    idemp_redis: _InMemoryAsyncRedis,
) -> AsyncGenerator[AsyncClient, None]:
    async def _override_db() -> AsyncGenerator[_ConcurrentInMemoryAsyncSession, None]:
        yield idemp_db_session

    async def _override_redis() -> AsyncGenerator[_InMemoryAsyncRedis, None]:
        yield idemp_redis

    previous = app.dependency_overrides.copy()
    app.dependency_overrides[get_db_session] = _override_db
    app.dependency_overrides[get_redis_client] = _override_redis

    transport = ASGITransport(app=app)
    try:
        async with AsyncClient(
            transport=transport,
            base_url="http://testserver",
        ) as client:
            yield client
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous)


@pytest.mark.asyncio
class TestV1CallerAndPayloadIdempotency:
    """End-to-end integration tests for caller- and payload-bound idempotency."""

    async def test_idempotent_retry_returns_identical_response_and_single_row(
        self,
        idemp_client: AsyncClient,
        idemp_db_session: _ConcurrentInMemoryAsyncSession,
    ) -> None:
        token = _issue_token(sub="caller-a", tenant_id="tenant-a")
        payload = _v1_payload(confidence=0.9)
        headers = {
            "Authorization": f"Bearer {token}",
            "Idempotency-Key": f"retry-{uuid4()}",
        }

        r1 = await idemp_client.post(
            "/v1/risk-assessments", json=payload, headers=headers
        )
        r2 = await idemp_client.post(
            "/v1/risk-assessments", json=payload, headers=headers
        )

        assert r1.status_code == 201, r1.text
        assert r2.status_code == 200, r2.text
        assert r1.json() == r2.json()
        assert len(idemp_db_session.assessment_rows) == 1

    async def test_reused_key_with_modified_payload_or_query_returns_409_conflict(
        self,
        idemp_client: AsyncClient,
        idemp_db_session: _ConcurrentInMemoryAsyncSession,
    ) -> None:
        token = _issue_token(sub="caller-a", tenant_id="tenant-a")
        idemp_key = f"key-123-{uuid4()}"
        headers = {
            "Authorization": f"Bearer {token}",
            "Idempotency-Key": idemp_key,
        }

        payload_1 = _v1_payload(confidence=0.9)
        r1 = await idemp_client.post(
            "/v1/risk-assessments", json=payload_1, headers=headers
        )
        assert r1.status_code == 201, r1.text

        # Modify confidence
        payload_2 = json.loads(json.dumps(payload_1))
        payload_2["detection_event"]["metrics"]["confidence"] = 0.5
        r2 = await idemp_client.post(
            "/v1/risk-assessments", json=payload_2, headers=headers
        )
        assert r2.status_code == 409, r2.text
        assert r2.json()["error_code"] == "IDEMPOTENCY_CONFLICT"
        assert "assessment_id" not in r2.json()

        # Modify query parameter (policy_version) with identical body
        r3 = await idemp_client.post(
            "/v1/risk-assessments?policy_version=risk-policy-2026-01",
            json=payload_1,
            headers=headers,
        )
        assert r3.status_code == 409, r3.text
        assert r3.json()["error_code"] == "IDEMPOTENCY_CONFLICT"

        assert len(idemp_db_session.assessment_rows) == 1

    async def test_json_key_ordering_and_whitespace_invariance(
        self,
        idemp_client: AsyncClient,
        idemp_db_session: _ConcurrentInMemoryAsyncSession,
    ) -> None:
        token = _issue_token(sub="caller-a", tenant_id="tenant-a")
        idemp_key = f"canon-{uuid4()}"
        payload = _v1_payload(confidence=0.9)

        raw_1 = json.dumps(payload, sort_keys=False, indent=4).encode("utf-8")
        # Reverse top-level & nested keys and compact whitespace
        reversed_payload = {
            "investigation_result": {
                "evidence_summary": {
                    "source_artifact": payload["investigation_result"][
                        "evidence_summary"
                    ]["source_artifact"],
                    "corroborated_events": payload["investigation_result"][
                        "evidence_summary"
                    ]["corroborated_events"],
                },
                "touched_endpoints_detail": payload["investigation_result"][
                    "touched_endpoints_detail"
                ],
                "telemetry": dict(
                    reversed(list(payload["investigation_result"]["telemetry"].items()))
                ),
                "correlation_id": payload["investigation_result"]["correlation_id"],
                "detection_event_id": payload["investigation_result"][
                    "detection_event_id"
                ],
            },
            "detection_event": dict(reversed(list(payload["detection_event"].items()))),
        }
        raw_2 = json.dumps(reversed_payload, separators=(",", ":")).encode("utf-8")

        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Idempotency-Key": idemp_key,
        }
        r1 = await idemp_client.post(
            "/v1/risk-assessments", content=raw_1, headers=headers
        )
        r2 = await idemp_client.post(
            "/v1/risk-assessments", content=raw_2, headers=headers
        )

        assert r1.status_code == 201, r1.text
        assert r2.status_code == 200, r2.text
        assert r1.json() == r2.json()
        assert len(idemp_db_session.assessment_rows) == 1

    async def test_cross_caller_isolation_with_shared_idempotency_key(
        self,
        idemp_client: AsyncClient,
        idemp_db_session: _ConcurrentInMemoryAsyncSession,
    ) -> None:
        shared_key = f"shared-key-{uuid4()}"
        token_a = _issue_token(sub="user-a", tenant_id="tenant-a")
        token_b = _issue_token(sub="user-b", tenant_id="tenant-b")
        token_a2 = _issue_token(sub="user-b", tenant_id="tenant-a")

        p_a = _v1_payload(confidence=0.9)
        p_b = _v1_payload(confidence=0.5)
        p_a2 = _v1_payload(confidence=0.2)

        r_a = await idemp_client.post(
            "/v1/risk-assessments",
            json=p_a,
            headers={
                "Authorization": f"Bearer {token_a}",
                "Idempotency-Key": shared_key,
            },
        )
        r_b = await idemp_client.post(
            "/v1/risk-assessments",
            json=p_b,
            headers={
                "Authorization": f"Bearer {token_b}",
                "Idempotency-Key": shared_key,
            },
        )
        r_a2 = await idemp_client.post(
            "/v1/risk-assessments",
            json=p_a2,
            headers={
                "Authorization": f"Bearer {token_a2}",
                "Idempotency-Key": shared_key,
            },
        )

        assert r_a.status_code == 201
        assert r_b.status_code == 201
        assert r_a2.status_code == 201
        assert (
            len(
                {
                    r_a.json()["assessment_id"],
                    r_b.json()["assessment_id"],
                    r_a2.json()["assessment_id"],
                }
            )
            == 3
        )
        assert len(idemp_db_session.assessment_rows) == 3

    async def test_failed_execution_releases_lock_and_allows_retry_recovery(
        self,
        idemp_client: AsyncClient,
        idemp_db_session: _ConcurrentInMemoryAsyncSession,
        idemp_redis: _InMemoryAsyncRedis,
    ) -> None:
        token = _issue_token(sub="caller-a", tenant_id="tenant-a")
        headers = {
            "Authorization": f"Bearer {token}",
            "Idempotency-Key": f"recover-{uuid4()}",
        }
        payload = _v1_payload(confidence=0.9)

        idemp_db_session.fail_next_flush = True
        with pytest.raises(
            RuntimeError, match="Simulated transient persistence failure"
        ):
            await idemp_client.post(
                "/v1/risk-assessments", json=payload, headers=headers
            )
        assert idemp_redis.kv == {}
        assert len(idemp_db_session.assessment_rows) == 0

        r_retry = await idemp_client.post(
            "/v1/risk-assessments", json=payload, headers=headers
        )
        assert r_retry.status_code == 201, r_retry.text
        assert len(idemp_db_session.assessment_rows) == 1

    async def test_concurrent_identical_requests_coalesce_to_single_db_row(
        self,
        idemp_client: AsyncClient,
        idemp_db_session: _ConcurrentInMemoryAsyncSession,
    ) -> None:
        token = _issue_token(sub="caller-a", tenant_id="tenant-a")
        headers = {
            "Authorization": f"Bearer {token}",
            "Idempotency-Key": f"concurrent-same-{uuid4()}",
        }
        payload = _v1_payload(confidence=0.9)

        responses = await asyncio.gather(
            *[
                idemp_client.post("/v1/risk-assessments", json=payload, headers=headers)
                for _ in range(10)
            ]
        )

        statuses = [r.status_code for r in responses]
        assert statuses.count(201) == 1
        assert statuses.count(200) == 9
        bodies = [r.json() for r in responses]
        first_id = bodies[0]["assessment_id"]
        assert all(b["assessment_id"] == first_id for b in bodies)
        assert all(b == bodies[0] for b in bodies)
        assert len(idemp_db_session.assessment_rows) == 1

    async def test_concurrent_conflicting_requests_reject_with_409(
        self,
        idemp_client: AsyncClient,
        idemp_db_session: _ConcurrentInMemoryAsyncSession,
    ) -> None:
        token = _issue_token(sub="caller-a", tenant_id="tenant-a")
        headers = {
            "Authorization": f"Bearer {token}",
            "Idempotency-Key": f"concurrent-conflict-{uuid4()}",
        }
        p1 = _v1_payload(confidence=0.9)
        p2 = _v1_payload(confidence=0.4)

        r1, r2 = await asyncio.gather(
            idemp_client.post("/v1/risk-assessments", json=p1, headers=headers),
            idemp_client.post("/v1/risk-assessments", json=p2, headers=headers),
        )

        statuses = sorted([r1.status_code, r2.status_code])
        assert statuses == [201, 409]
        conflict_resp = r2 if r2.status_code == 409 else r1
        assert conflict_resp.json()["error_code"] == "IDEMPOTENCY_CONFLICT"
        assert len(idemp_db_session.assessment_rows) == 1
