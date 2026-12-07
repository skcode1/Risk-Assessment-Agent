"""
Isolated PostgreSQL and Redis Resilience Integration Tests.

Exercises all five production resilience dimensions against real PostgreSQL and
Redis instances (bound via ``DATABASE_URL`` / ``REDIS_URL`` or Testcontainers):
1. Timeouts (Redis command timeout, Idempotency wait timeout, Postgres commit timeout)
2. Outages (Redis unreachable on write, Postgres unreachable on read and write)
3. Retries (transient failure rollback & lock cleanup followed by 201 recovery + 200 replay)
4. Duplicates (sequential duplicate suppression and 409 payload conflict preservation)
5. Concurrency (`asyncio.gather` 15-way identical burst and 20-way multi-tenant write contention)
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import jwt
import pytest
import redis.asyncio as aioredis
from httpx import ASGITransport, AsyncClient
from redis.exceptions import TimeoutError as RedisTimeoutError
from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.exc import TimeoutError as SQLAlchemyTimeoutError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.v1.schemas import V1RiskAssessmentRequest
from app.core import idempotency as idempotency_module
from app.core.config import settings
from app.core.database import get_db_session
from app.core.idempotency import (
    IdempotencyAcquisition,
    IdempotencyManager,
    build_idempotency_redis_key,
    hash_caller_scope,
)
from app.core.redis import get_redis_client
from app.db.models.assessment import RiskAssessmentModel
from app.db.models.idempotency import IdempotencyRecordModel
from app.domain.models.enums import (
    DetectionSeverity,
    DetectionSourceType,
    EndpointClass,
)
from app.main import app

pytestmark = pytest.mark.asyncio


def _issue_jwt(*, sub: str, tenant_id: str) -> str:
    now = datetime.now(UTC)
    return jwt.encode(
        {
            "sub": sub,
            "preferred_username": f"resilience-{sub}",
            "tenant_id": tenant_id,
            "roles": ["ROLE_SECURITY_ADMIN", "ROLE_SOC_LEAD"],
            "scope": "assessments:read assessments:write assessments:override",
            "iat": int(now.timestamp()),
            "exp": int(now.timestamp()) + 3600,
        },
        settings.security.JWT_SECRET_KEY.get_secret_value(),
        algorithm=settings.security.JWT_ALGORITHM,
    )


def _v1_payload(
    *, confidence: float = 0.9, source_ip: str = "10.1.2.3"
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
                "rule_id": "RULE-RESIL-001",
                "rule_name": "Lateral Movement Probe",
                "source_ip": source_ip,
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
                "source_artifact": "edr-resilience-check",
            },
        },
    }


async def _count_assessments(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    tenant_id: str | None = None,
) -> int:
    async with session_factory() as session:
        stmt = select(func.count(RiskAssessmentModel.assessment_id))
        if tenant_id is not None:
            stmt = stmt.where(RiskAssessmentModel.tenant_id == tenant_id)
        return int((await session.execute(stmt)).scalar() or 0)


class TestPostgresAndRedisResilience:
    """Real PostgreSQL & Redis resilience integration suite."""

    async def test_redis_command_timeout_returns_504_and_commits_zero_rows(
        self,
        db_session_factory: async_sessionmaker[AsyncSession],
        async_redis: aioredis.Redis,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        async def _timeout_set(*args: Any, **kwargs: Any) -> bool:
            raise RedisTimeoutError("Simulated Redis SET command timeout")

        monkeypatch.setattr(async_redis, "set", _timeout_set)

        async def _override_db() -> AsyncGenerator[AsyncSession, None]:
            async with db_session_factory() as session:
                try:
                    yield session
                    await session.commit()
                except Exception:
                    await session.rollback()
                    raise

        async def _override_redis() -> AsyncGenerator[aioredis.Redis, None]:
            yield async_redis

        app.dependency_overrides[get_db_session] = _override_db
        app.dependency_overrides[get_redis_client] = _override_redis
        try:
            token = _issue_jwt(sub="resil-user-1", tenant_id="tenant-resil")
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="http://testserver",
                headers={"Authorization": f"Bearer {token}"},
            ) as client:
                resp = await client.post(
                    "/v1/risk-assessments",
                    json=_v1_payload(),
                    headers={"Idempotency-Key": f"timeout-redis-{uuid4()}"},
                )

            assert resp.status_code == 504
            assert resp.json()["error_code"] == "CACHE_TIMEOUT"
            assert resp.headers.get("Retry-After") == "2"
            assert (
                await _count_assessments(db_session_factory, tenant_id="tenant-resil")
                == 0
            )
        finally:
            app.dependency_overrides.clear()

    async def test_idempotency_lock_wait_timeout_returns_409_with_retry_after(
        self,
        db_session_factory: async_sessionmaker[AsyncSession],
        async_redis: aioredis.Redis,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(idempotency_module, "DEFAULT_WAIT_TIMEOUT_SECONDS", 0.15)
        payload = _v1_payload()
        idemp_key = f"wait-timeout-{uuid4()}"
        token = _issue_jwt(sub="resil-user-2", tenant_id="tenant-resil")

        # Seed a peer IN_PROGRESS lock directly in real Redis
        from app.core.idempotency import compute_canonical_payload_hash

        payload_hash = compute_canonical_payload_hash(
            V1RiskAssessmentRequest.model_validate(payload),
            target_params={
                "route": "POST:/v1/risk-assessments",
                "policy_version": None,
            },
        )
        redis_key = build_idempotency_redis_key(
            caller_scope="tenant-resil:resil-user-2",
            idempotency_key=idemp_key,
        )
        await async_redis.set(
            redis_key,
            json.dumps(
                {
                    "state": "IN_PROGRESS",
                    "payload_hash": payload_hash,
                    "status_code": None,
                    "response_body": None,
                    "created_at": datetime.now(UTC).isoformat(),
                },
                separators=(",", ":"),
            ),
            ex=30,
        )

        async def _override_db() -> AsyncGenerator[AsyncSession, None]:
            async with db_session_factory() as session:
                yield session

        async def _override_redis() -> AsyncGenerator[aioredis.Redis, None]:
            yield async_redis

        app.dependency_overrides[get_db_session] = _override_db
        app.dependency_overrides[get_redis_client] = _override_redis
        try:
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="http://testserver",
                headers={"Authorization": f"Bearer {token}"},
            ) as client:
                resp = await client.post(
                    "/v1/risk-assessments",
                    json=payload,
                    headers={"Idempotency-Key": idemp_key},
                )

            assert resp.status_code == 409
            assert resp.json()["error_code"] == "IDEMPOTENCY_CONFLICT"
            assert resp.headers.get("Retry-After") == "1"
            assert (
                await _count_assessments(db_session_factory, tenant_id="tenant-resil")
                == 0
            )
        finally:
            app.dependency_overrides.clear()

    async def test_postgres_commit_timeout_rolls_back_and_releases_redis_lock(
        self,
        db_session_factory: async_sessionmaker[AsyncSession],
        async_redis: aioredis.Redis,
    ) -> None:
        class _TimeoutOnCommitSession:
            def __init__(self, inner: AsyncSession) -> None:
                self._inner = inner

            def __getattr__(self, name: str) -> Any:
                return getattr(self._inner, name)

            async def commit(self) -> None:
                raise SQLAlchemyTimeoutError(
                    "Simulated Postgres commit statement timeout"
                )

        async def _override_db() -> AsyncGenerator[Any, None]:
            async with db_session_factory() as session:
                wrapped = _TimeoutOnCommitSession(session)
                try:
                    yield wrapped
                    await session.commit()
                except Exception:
                    await session.rollback()
                    raise

        async def _override_redis() -> AsyncGenerator[aioredis.Redis, None]:
            yield async_redis

        app.dependency_overrides[get_db_session] = _override_db
        app.dependency_overrides[get_redis_client] = _override_redis
        try:
            token = _issue_jwt(sub="resil-user-3", tenant_id="tenant-resil")
            idemp_key = f"pg-commit-timeout-{uuid4()}"
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="http://testserver",
                headers={"Authorization": f"Bearer {token}"},
            ) as client:
                resp = await client.post(
                    "/v1/risk-assessments",
                    json=_v1_payload(),
                    headers={"Idempotency-Key": idemp_key},
                )

            assert resp.status_code == 504
            assert resp.json()["error_code"] == "DATABASE_TIMEOUT"
            assert resp.headers.get("Retry-After") == "2"

            redis_key = build_idempotency_redis_key(
                caller_scope="tenant-resil:resil-user-3",
                idempotency_key=idemp_key,
            )
            assert await async_redis.get(redis_key) is None
            assert (
                await _count_assessments(db_session_factory, tenant_id="tenant-resil")
                == 0
            )
        finally:
            app.dependency_overrides.clear()

    async def test_redis_unreachable_outage_returns_503_without_db_writes(
        self,
        db_session_factory: async_sessionmaker[AsyncSession],
    ) -> None:
        dead_redis = aioredis.Redis.from_url(
            "redis://127.0.0.1:59999/0",
            decode_responses=True,
            socket_connect_timeout=0.2,
            socket_timeout=0.2,
        )

        async def _override_db() -> AsyncGenerator[AsyncSession, None]:
            async with db_session_factory() as session:
                yield session

        async def _override_redis() -> AsyncGenerator[aioredis.Redis, None]:
            yield dead_redis

        app.dependency_overrides[get_db_session] = _override_db
        app.dependency_overrides[get_redis_client] = _override_redis
        try:
            token = _issue_jwt(sub="resil-user-4", tenant_id="tenant-resil")
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="http://testserver",
                headers={"Authorization": f"Bearer {token}"},
            ) as client:
                resp = await client.post(
                    "/v1/risk-assessments",
                    json=_v1_payload(),
                    headers={"Idempotency-Key": f"redis-outage-{uuid4()}"},
                )

            assert resp.status_code == 503
            assert resp.json()["error_code"] == "CACHE_UNAVAILABLE"
            assert "Traceback" not in resp.text
            assert (
                await _count_assessments(db_session_factory, tenant_id="tenant-resil")
                == 0
            )
        finally:
            app.dependency_overrides.clear()
            await dead_redis.aclose()

    async def test_postgres_unreachable_returns_503_and_leaves_no_completed_redis_cache(
        self,
        async_redis: aioredis.Redis,
    ) -> None:
        class _OutageSession:
            async def execute(self, *args: Any, **kwargs: Any) -> Any:
                raise OperationalError(
                    "SELECT 1", {}, Exception("connection refused to postgres")
                )

            async def commit(self) -> None:
                pass

            async def rollback(self) -> None:
                pass

        async def _override_db() -> AsyncGenerator[Any, None]:
            yield _OutageSession()

        async def _override_redis() -> AsyncGenerator[aioredis.Redis, None]:
            yield async_redis

        app.dependency_overrides[get_db_session] = _override_db
        app.dependency_overrides[get_redis_client] = _override_redis
        try:
            token = _issue_jwt(sub="resil-user-5", tenant_id="tenant-resil")
            idemp_key = f"pg-outage-{uuid4()}"
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="http://testserver",
                headers={"Authorization": f"Bearer {token}"},
            ) as client:
                get_resp = await client.get(f"/v1/risk-assessments/{uuid4()}")
                post_resp = await client.post(
                    "/v1/risk-assessments",
                    json=_v1_payload(),
                    headers={"Idempotency-Key": idemp_key},
                )

            assert get_resp.status_code == 503
            assert get_resp.json()["error_code"] == "DATABASE_UNAVAILABLE"
            assert post_resp.status_code == 503
            assert post_resp.json()["error_code"] == "DATABASE_UNAVAILABLE"

            redis_key = build_idempotency_redis_key(
                caller_scope="tenant-resil:resil-user-5",
                idempotency_key=idemp_key,
            )
            assert await async_redis.get(redis_key) is None
        finally:
            app.dependency_overrides.clear()

    async def test_transient_outage_retry_and_duplicate_conflict_semantics(
        self,
        db_session_factory: async_sessionmaker[AsyncSession],
        async_redis: aioredis.Redis,
    ) -> None:
        fail_state = {"fail_commit": True}

        class _FailOnceSession:
            def __init__(self, inner: AsyncSession) -> None:
                self._inner = inner

            def __getattr__(self, name: str) -> Any:
                return getattr(self._inner, name)

            async def commit(self) -> None:
                if fail_state["fail_commit"]:
                    fail_state["fail_commit"] = False
                    raise OperationalError(
                        "COMMIT", {}, Exception("transient connection reset")
                    )
                await self._inner.commit()

        async def _override_db() -> AsyncGenerator[Any, None]:
            async with db_session_factory() as session:
                wrapped = _FailOnceSession(session)
                try:
                    yield wrapped
                    await session.commit()
                except Exception:
                    await session.rollback()
                    raise

        async def _override_redis() -> AsyncGenerator[aioredis.Redis, None]:
            yield async_redis

        app.dependency_overrides[get_db_session] = _override_db
        app.dependency_overrides[get_redis_client] = _override_redis
        try:
            token = _issue_jwt(sub="resil-user-6", tenant_id="tenant-retry")
            payload = _v1_payload()
            idemp_key = f"retry-dup-{uuid4()}"
            headers = {
                "Authorization": f"Bearer {token}",
                "Idempotency-Key": idemp_key,
            }

            async with AsyncClient(
                transport=ASGITransport(app=app), base_url="http://testserver"
            ) as client:
                # Attempt 1: transient commit failure -> 503, 0 DB rows, lock cleaned up
                r1 = await client.post(
                    "/v1/risk-assessments", json=payload, headers=headers
                )
                assert r1.status_code == 503
                assert (
                    await _count_assessments(
                        db_session_factory, tenant_id="tenant-retry"
                    )
                    == 0
                )

                # Attempt 2: retry succeeds cleanly -> 201 Created, 1 DB row
                r2 = await client.post(
                    "/v1/risk-assessments", json=payload, headers=headers
                )
                assert r2.status_code == 201, r2.text
                assert (
                    await _count_assessments(
                        db_session_factory, tenant_id="tenant-retry"
                    )
                    == 1
                )

                # Attempt 3: duplicate replay -> 200 OK with identical body, still 1 DB row
                r3 = await client.post(
                    "/v1/risk-assessments", json=payload, headers=headers
                )
                assert r3.status_code == 200, r3.text
                assert r3.json() == r2.json()
                assert (
                    await _count_assessments(
                        db_session_factory, tenant_id="tenant-retry"
                    )
                    == 1
                )

                # Attempt 4: reused key with mutated payload -> 409 Conflict, original row untouched
                mutated = json.loads(json.dumps(payload))
                mutated["detection_event"]["metrics"]["confidence"] = 0.25
                r4 = await client.post(
                    "/v1/risk-assessments", json=mutated, headers=headers
                )
                assert r4.status_code == 409
                assert r4.json()["error_code"] == "IDEMPOTENCY_CONFLICT"
                assert (
                    await _count_assessments(
                        db_session_factory, tenant_id="tenant-retry"
                    )
                    == 1
                )
        finally:
            app.dependency_overrides.clear()

    async def test_concurrent_identical_burst_and_multi_tenant_contention(
        self,
        db_session_factory: async_sessionmaker[AsyncSession],
        async_redis: aioredis.Redis,
    ) -> None:
        async def _override_db() -> AsyncGenerator[AsyncSession, None]:
            async with db_session_factory() as session:
                try:
                    yield session
                    await session.commit()
                except Exception:
                    await session.rollback()
                    raise

        async def _override_redis() -> AsyncGenerator[aioredis.Redis, None]:
            yield async_redis

        app.dependency_overrides[get_db_session] = _override_db
        app.dependency_overrides[get_redis_client] = _override_redis
        try:
            # 1) 15-way identical concurrent burst
            burst_token = _issue_jwt(sub="burst-user", tenant_id="tenant-burst")
            burst_payload = _v1_payload()
            burst_headers = {
                "Authorization": f"Bearer {burst_token}",
                "Idempotency-Key": f"burst-15-{uuid4()}",
            }

            async with AsyncClient(
                transport=ASGITransport(app=app), base_url="http://testserver"
            ) as client:
                burst_responses = await asyncio.gather(
                    *[
                        client.post(
                            "/v1/risk-assessments",
                            json=burst_payload,
                            headers=burst_headers,
                        )
                        for _ in range(15)
                    ]
                )

                statuses = sorted(r.status_code for r in burst_responses)
                assert statuses == [200] * 14 + [201]
                assessment_ids = {r.json()["assessment_id"] for r in burst_responses}
                assert len(assessment_ids) == 1
                assert (
                    await _count_assessments(
                        db_session_factory, tenant_id="tenant-burst"
                    )
                    == 1
                )

                # 2) 20-way concurrent multi-tenant write contention (10 alpha + 10 beta)
                alpha_token = _issue_jwt(sub="alpha-worker", tenant_id="tenant_alpha")
                beta_token = _issue_jwt(sub="beta-worker", tenant_id="tenant_beta")

                async def _submit(tok: str) -> Any:
                    return await client.post(
                        "/v1/risk-assessments",
                        json=_v1_payload(),
                        headers={
                            "Authorization": f"Bearer {tok}",
                            "Idempotency-Key": f"mt-{uuid4()}",
                        },
                    )

                mt_tasks = [
                    _submit(alpha_token if i % 2 == 0 else beta_token)
                    for i in range(20)
                ]
                mt_responses = await asyncio.gather(*mt_tasks)

                assert all(r.status_code == 201 for r in mt_responses)
                assert (
                    await _count_assessments(
                        db_session_factory, tenant_id="tenant_alpha"
                    )
                    == 10
                )
                assert (
                    await _count_assessments(
                        db_session_factory, tenant_id="tenant_beta"
                    )
                    == 10
                )

                # Verify cross-tenant key isolation holds in Redis hash scoping
                assert hash_caller_scope(
                    "tenant_alpha:alpha-worker"
                ) != hash_caller_scope("tenant_beta:beta-worker")
        finally:
            app.dependency_overrides.clear()

    async def test_post_commit_redis_failure_falls_back_to_postgres_idempotency_ledger(
        self,
        db_session_factory: async_sessionmaker[AsyncSession],
        async_redis: aioredis.Redis,
    ) -> None:
        class _FailMarkCompletedRedisWrapper:
            def __init__(self, inner: aioredis.Redis) -> None:
                self._inner = inner
                self.fail_non_nx = True

            def __getattr__(self, name: str) -> Any:
                return getattr(self._inner, name)

            async def set(
                self,
                key: str,
                value: str,
                ex: int | None = None,
                nx: bool = False,
            ) -> bool:
                if not nx and self.fail_non_nx:
                    self.fail_non_nx = False
                    raise RedisTimeoutError("Simulated post-commit Redis SET timeout")
                return bool(await self._inner.set(key, value, ex=ex, nx=nx))

        wrapped_redis = _FailMarkCompletedRedisWrapper(async_redis)

        async def _override_db() -> AsyncGenerator[AsyncSession, None]:
            async with db_session_factory() as session:
                try:
                    yield session
                    await session.commit()
                except Exception:
                    await session.rollback()
                    raise

        async def _override_redis() -> AsyncGenerator[Any, None]:
            yield wrapped_redis

        app.dependency_overrides[get_db_session] = _override_db
        app.dependency_overrides[get_redis_client] = _override_redis
        try:
            token = _issue_jwt(sub="resil-dual-1", tenant_id="tenant-dual")
            payload = _v1_payload()
            idemp_key = f"dual-pg-{uuid4()}"
            headers = {
                "Authorization": f"Bearer {token}",
                "Idempotency-Key": idemp_key,
            }

            async with AsyncClient(
                transport=ASGITransport(app=app), base_url="http://testserver"
            ) as client:
                r1 = await client.post(
                    "/v1/risk-assessments", json=payload, headers=headers
                )
                assert r1.status_code == 201, r1.text
                assert (
                    await _count_assessments(
                        db_session_factory, tenant_id="tenant-dual"
                    )
                    == 1
                )

                # Retry recovers from Postgres idempotency_records & warms Redis
                r2 = await client.post(
                    "/v1/risk-assessments", json=payload, headers=headers
                )
                assert r2.status_code == 200, r2.text
                assert r2.json() == r1.json()
                assert (
                    await _count_assessments(
                        db_session_factory, tenant_id="tenant-dual"
                    )
                    == 1
                )

                # Flush Redis and attempt mutated payload -> 409 from Postgres ledger
                await async_redis.flushdb()
                mutated = json.loads(json.dumps(payload))
                mutated["detection_event"]["metrics"]["confidence"] = 0.2
                r3 = await client.post(
                    "/v1/risk-assessments", json=mutated, headers=headers
                )
                assert r3.status_code == 409
                assert r3.json()["error_code"] == "IDEMPOTENCY_CONFLICT"
        finally:
            app.dependency_overrides.clear()

    async def test_postgres_unique_constraint_race_recovers_without_duplicates(
        self,
        db_session_factory: async_sessionmaker[AsyncSession],
        async_redis: aioredis.Redis,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        async def _override_db() -> AsyncGenerator[AsyncSession, None]:
            async with db_session_factory() as session:
                try:
                    yield session
                    await session.commit()
                except Exception:
                    await session.rollback()
                    raise

        async def _override_redis() -> AsyncGenerator[aioredis.Redis, None]:
            yield async_redis

        app.dependency_overrides[get_db_session] = _override_db
        app.dependency_overrides[get_redis_client] = _override_redis
        try:
            token = _issue_jwt(sub="resil-race-1", tenant_id="tenant-pg-race")
            payload = _v1_payload()
            idemp_key = f"pg-race-{uuid4()}"
            headers = {
                "Authorization": f"Bearer {token}",
                "Idempotency-Key": idemp_key,
            }

            async with AsyncClient(
                transport=ASGITransport(app=app), base_url="http://testserver"
            ) as client:
                r1 = await client.post(
                    "/v1/risk-assessments", json=payload, headers=headers
                )
                assert r1.status_code == 201

                await async_redis.flushdb()
                orig_lookup = IdempotencyManager._lookup_durable_record
                calls = 0

                async def _race_lookup(
                    mgr_self: IdempotencyManager, *args: Any, **kwargs: Any
                ) -> IdempotencyRecordModel | None:
                    nonlocal calls
                    calls += 1
                    if calls == 1:
                        return None
                    return await orig_lookup(mgr_self, *args, **kwargs)

                async def _race_acquire(
                    *args: Any, **kwargs: Any
                ) -> IdempotencyAcquisition:
                    return IdempotencyAcquisition(acquired=True)

                monkeypatch.setattr(
                    IdempotencyManager, "acquire_or_wait", _race_acquire
                )
                monkeypatch.setattr(
                    IdempotencyManager, "_lookup_durable_record", _race_lookup
                )

                r2 = await client.post(
                    "/v1/risk-assessments", json=payload, headers=headers
                )
                assert r2.status_code == 200, r2.text
                assert r2.json() == r1.json()
                assert (
                    await _count_assessments(
                        db_session_factory, tenant_id="tenant-pg-race"
                    )
                    == 1
                )
        finally:
            app.dependency_overrides.clear()
