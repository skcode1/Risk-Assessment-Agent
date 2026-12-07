"""
In-process unit and ASGI resilience verification suite for timeouts, outages,
atomic rollbacks, lock release on failure, and retry recovery.

Runs without external PostgreSQL/Redis daemons so failure-handling guarantees
remain continuously verified alongside the live-DB resilience integration suite.
"""

from __future__ import annotations

import json
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from typing import Any, Self
from uuid import uuid4

import jwt
import pytest
from httpx import ASGITransport, AsyncClient
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError
from sqlalchemy.exc import OperationalError
from sqlalchemy.exc import TimeoutError as SQLAlchemyTimeoutError

from app.api.v1.schemas import V1RiskAssessmentRequest
from app.core.config import settings
from app.core.database import get_db_session
from app.core.idempotency import (
    build_idempotency_redis_key,
    compute_canonical_payload_hash,
)
from app.core.redis import get_redis_client
from app.db.models.assessment import RiskAssessmentModel
from app.db.models.policy import PolicyModel
from app.domain.models.enums import (
    DetectionSeverity,
    DetectionSourceType,
    EndpointClass,
)
from app.domain.models.policy import RiskPolicy
from app.main import app

pytestmark = pytest.mark.asyncio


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


class _TransactionalInMemorySession:
    """In-memory AsyncSession double supporting atomic commit/rollback and injected failures."""

    def __init__(self, seed_policy: PolicyModel) -> None:
        self.policy = seed_policy
        self.committed: list[Any] = []
        self.pending: list[Any] = []
        self.rollback_calls = 0
        self.next_commit_error: Exception | None = None
        self.next_query_error: Exception | None = None

    async def execute(self, statement: Any) -> _FakeScalarResult:
        if self.next_query_error is not None:
            err = self.next_query_error
            self.next_query_error = None
            raise err
        stmt_text = str(statement)
        if "FROM policies" in stmt_text:
            return _FakeScalarResult(first_obj=self.policy)
        return _FakeScalarResult(scalar_val=0)

    def add(self, obj: Any) -> None:
        self.pending.append(obj)

    def add_all(self, instances: list[Any]) -> None:
        self.pending.extend(instances)

    async def flush(self) -> None:
        now = datetime.now(UTC)
        for obj in self.pending:
            if isinstance(obj, RiskAssessmentModel) and obj.created_at is None:
                obj.created_at = now

    async def commit(self) -> None:
        if self.next_commit_error is not None:
            err = self.next_commit_error
            self.next_commit_error = None
            raise err
        self.committed.extend(self.pending)
        self.pending.clear()

    async def rollback(self) -> None:
        self.rollback_calls += 1
        self.pending.clear()

    @property
    def committed_assessments(self) -> list[RiskAssessmentModel]:
        return [o for o in self.committed if isinstance(o, RiskAssessmentModel)]


class _FakePipeline:
    def __init__(self, store: _InMemoryRedis) -> None:
        self._store = store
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
        return [
            self._store.zset_counts.get(key, 0) if op == "zcard" else 0
            for op, key in self._ops
        ]


class _InMemoryRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.zset_counts: dict[str, int] = {}
        self.next_set_error: Exception | None = None

    async def set(
        self, key: str, value: str, ex: int | None = None, nx: bool = False
    ) -> bool:
        if self.next_set_error is not None:
            err = self.next_set_error
            self.next_set_error = None
            raise err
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


def _seed_policy() -> PolicyModel:
    domain_policy = RiskPolicy.create_spec_default(version="risk-policy-2026-01")
    return PolicyModel(
        policy_id=domain_policy.policy_id,
        tenant_id=None,
        name=domain_policy.name,
        version=domain_policy.version,
        description=domain_policy.description,
        is_active=True,
        weight_behavior=domain_policy.weights.behavior,
        weight_frequency=domain_policy.weights.frequency,
        weight_sensitivity=domain_policy.weights.sensitivity,
        weight_history=domain_policy.weights.history,
        thresholds_config={
            "tiers": [
                {
                    "category": t.category.value,
                    "min_score": float(t.min_score),
                    "max_score": float(t.max_score),
                }
                for t in domain_policy.thresholds.tiers
            ]
        },
        endpoint_class_weights={
            ep.value: float(wt)
            for ep, wt in domain_policy.endpoint_class_weights.items()
        },
        metadata_info={},
        created_by="system:test",
        created_at=domain_policy.created_at,
        updated_at=domain_policy.updated_at,
    )


def _issue_token(*, sub: str = "resil-u1", tenant_id: str = "tenant-resil") -> str:
    now = datetime.now(UTC)
    return jwt.encode(
        {
            "sub": sub,
            "preferred_username": sub,
            "tenant_id": tenant_id,
            "roles": ["ROLE_SECURITY_ADMIN"],
            "scope": "assessments:read assessments:write",
            "iat": int(now.timestamp()),
            "exp": int(now.timestamp()) + 3600,
        },
        settings.security.JWT_SECRET_KEY.get_secret_value(),
        algorithm=settings.security.JWT_ALGORITHM,
    )


def _valid_payload() -> dict[str, Any]:
    event_id = str(uuid4())
    correlation_id = str(uuid4())
    return {
        "detection_event": {
            "event_id": event_id,
            "correlation_id": correlation_id,
            "source_type": DetectionSourceType.EDR.value,
            "severity": DetectionSeverity.HIGH.value,
            "metrics": {"confidence": 0.9, "fidelity": 1.0, "rule_accuracy_hint": 95.0},
            "context": {
                "rule_id": "RULE-RESIL-UNIT",
                "rule_name": "Suspicious Token Use",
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
            "evidence_summary": {"corroborated_events": 17, "source_artifact": "edr"},
        },
    }


async def _make_client(
    db_double: _TransactionalInMemorySession, redis_double: _InMemoryRedis
) -> AsyncClient:
    async def _override_db() -> AsyncGenerator[Any, None]:
        try:
            yield db_double
            await db_double.commit()
        except Exception:
            await db_double.rollback()
            raise

    async def _override_redis() -> AsyncGenerator[Any, None]:
        yield redis_double

    app.dependency_overrides[get_db_session] = _override_db
    app.dependency_overrides[get_redis_client] = _override_redis
    return AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
        headers={"Authorization": f"Bearer {_issue_token()}"},
    )


class TestInProcessResilienceHandlers:
    """Verifies timeout, outage, rollback, lock release, and retry recovery."""

    async def test_redis_timeout_and_outage_fail_cleanly_with_504_and_503(self) -> None:
        db = _TransactionalInMemorySession(_seed_policy())
        redis = _InMemoryRedis()
        client = await _make_client(db, redis)
        try:
            redis.next_set_error = RedisTimeoutError("timed out")
            r_timeout = await client.post(
                "/v1/risk-assessments",
                json=_valid_payload(),
                headers={"Idempotency-Key": f"u-to-{uuid4()}"},
            )
            assert r_timeout.status_code == 504
            assert r_timeout.json()["error_code"] == "CACHE_TIMEOUT"
            assert r_timeout.headers.get("Retry-After") == "2"

            redis.next_set_error = RedisConnectionError("connection refused")
            r_outage = await client.post(
                "/v1/risk-assessments",
                json=_valid_payload(),
                headers={"Idempotency-Key": f"u-down-{uuid4()}"},
            )
            assert r_outage.status_code == 503
            assert r_outage.json()["error_code"] == "CACHE_UNAVAILABLE"
            assert r_outage.headers.get("Retry-After") == "5"
            assert len(db.committed_assessments) == 0
        finally:
            await client.aclose()
            app.dependency_overrides.clear()

    async def test_db_commit_timeout_and_outage_rollback_and_allow_clean_retry(
        self,
    ) -> None:
        db = _TransactionalInMemorySession(_seed_policy())
        redis = _InMemoryRedis()
        client = await _make_client(db, redis)
        try:
            payload = _valid_payload()
            idemp_key = f"u-retry-{uuid4()}"
            redis_key = build_idempotency_redis_key(
                caller_scope="tenant-resil:resil-u1", idempotency_key=idemp_key
            )

            # 1) DB commit timeout rolls back and deletes Redis lock
            db.next_commit_error = SQLAlchemyTimeoutError("statement timeout")
            r1 = await client.post(
                "/v1/risk-assessments",
                json=payload,
                headers={"Idempotency-Key": idemp_key},
            )
            assert r1.status_code == 504
            assert r1.json()["error_code"] == "DATABASE_TIMEOUT"
            assert db.rollback_calls >= 1
            assert len(db.committed_assessments) == 0
            assert redis_key not in redis.kv

            # 2) DB operational error rolls back and deletes Redis lock
            db.next_query_error = OperationalError("SELECT", {}, Exception("down"))
            r2 = await client.post(
                "/v1/risk-assessments",
                json=payload,
                headers={"Idempotency-Key": idemp_key},
            )
            assert r2.status_code == 503
            assert r2.json()["error_code"] == "DATABASE_UNAVAILABLE"
            assert redis_key not in redis.kv

            # 3) Clean retry commits once (201) and subsequent replay returns 200
            r3 = await client.post(
                "/v1/risk-assessments",
                json=payload,
                headers={"Idempotency-Key": idemp_key},
            )
            assert r3.status_code == 201
            assert len(db.committed_assessments) == 1
            cached = json.loads(redis.kv[redis_key])
            assert cached["state"] == "COMPLETED"
            assert cached["payload_hash"] == compute_canonical_payload_hash(
                V1RiskAssessmentRequest.model_validate(payload),
                target_params={
                    "route": "POST:/v1/risk-assessments",
                    "policy_version": None,
                },
            )

            r4 = await client.post(
                "/v1/risk-assessments",
                json=payload,
                headers={"Idempotency-Key": idemp_key},
            )
            assert r4.status_code == 200
            assert r4.json() == r3.json()
            assert len(db.committed_assessments) == 1
        finally:
            await client.aclose()
            app.dependency_overrides.clear()
