"""
End-to-End Synthetic V1 Control-Plane Lifecycle Verification Suite.

Exercises the complete V1 workflow in sequence:
1. V1 Risk Assessment Submission (`POST /v1/risk-assessments`, 201 Created)
2. Strict V1 Response Contract Verification (`V1RiskAssessmentResponse`, extra='forbid')
3. Direct Persistence & Immutable Audit Verification (`RiskAssessmentModel`,
   `DetectionModel`, `InvestigationModel`, `AuditLogModel` bound to `tenant_alpha`)
4. Idempotent Replay (`POST` replay -> 200 OK, single DB row) & Tenant Read Isolation
   (`tenant_alpha` GET -> 200 OK; `tenant_beta` GET -> 404 Not Found)
5. Asynchronous Containment Handoff (`POST .../actions/contain` -> 202 Accepted,
   `V1ContainmentActionResponse`, zero synchronous enforcement side effects)
6. Post-Containment Persistence & Audit Trail Verification (`QUEUED_FOR_CONTAINMENT`,
   `CONTAINMENT_HANDOFF_QUEUED`, updated detail retrieval metadata)

Supports dual execution automatically:
- When `DATABASE_URL` and `REDIS_URL` are set (CI / live local services), runs
  against real isolated PostgreSQL and Redis instances.
- When `DATABASE_URL` or `REDIS_URL` is absent, runs seamlessly against the
  SQLAlchemy-expression-aware in-process async DB and Redis doubles.
"""

from __future__ import annotations

import contextlib
import os
import subprocess
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from uuid import UUID, uuid4

import httpx
import jwt
import pytest
import pytest_asyncio
import redis.asyncio as aioredis
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.api.v1.schemas import (
    V1ContainmentActionResponse,
    V1RiskAssessmentRequest,
    V1RiskAssessmentResponse,
)
from app.core.config import settings
from app.core.database import get_db_session
from app.core.redis import get_redis_client
from app.db.models.assessment import RiskAssessmentModel
from app.db.models.audit import AuditLogModel
from app.db.models.detection import DetectionModel
from app.db.models.investigation import InvestigationModel
from app.domain.models.enums import (
    DetectionSeverity,
    DetectionSourceType,
    EndpointClass,
    RiskCategory,
)
from app.main import app
from tests.conftest import (
    _ensure_schema_and_trigger,
    _normalize_async_pg_url,
    _truncate_and_seed_baseline,
)
from tests.security.test_tenant_isolation import (
    _build_seed_policy,
    _InMemoryAsyncRedis,
    _MultiTenantInMemoryAsyncSession,
)

pytestmark = pytest.mark.asyncio


class _InProcessSessionContext:
    """Async context manager adapting `_MultiTenantInMemoryAsyncSession` to `sessionmaker`."""

    def __init__(self, session: _MultiTenantInMemoryAsyncSession) -> None:
        self._session = session

    async def __aenter__(self) -> _MultiTenantInMemoryAsyncSession:
        return self._session

    async def __aexit__(self, *exc: object) -> bool:
        return False


class _InProcessSessionFactory:
    def __init__(self, shared_session: _MultiTenantInMemoryAsyncSession) -> None:
        self.shared_session = shared_session

    def __call__(self) -> _InProcessSessionContext:
        return _InProcessSessionContext(self.shared_session)


def _issue_token(
    *,
    sub: str,
    tenant_id: str,
    roles: list[str],
    scopes: list[str],
) -> str:
    now = datetime.now(UTC)
    return jwt.encode(
        {
            "sub": sub,
            "preferred_username": sub,
            "tenant_id": tenant_id,
            "roles": roles,
            "scope": " ".join(scopes),
            "iat": int(now.timestamp()),
            "exp": int(now.timestamp()) + 3600,
        },
        settings.security.JWT_SECRET_KEY.get_secret_value(),
        algorithm=settings.security.JWT_ALGORITHM,
    )


def _synthetic_lateral_movement_payload() -> dict[str, Any]:
    event_id = str(uuid4())
    correlation_id = str(uuid4())
    timestamp_iso = datetime.now(UTC).isoformat()
    return {
        "source_ip": "10.42.88.15",
        "detection_event": {
            "event_id": event_id,
            "correlation_id": correlation_id,
            "source_type": DetectionSourceType.EDR.value,
            "severity": DetectionSeverity.HIGH.value,
            "detected_at": timestamp_iso,
            "metrics": {
                "confidence": 0.9,
                "fidelity": 1.0,
                "rule_accuracy_hint": 95.0,
            },
            "context": {
                "rule_id": "RULE-E2E-LAT-001",
                "rule_name": "SMB Lateral Movement & Privilege Escalation on DB Tier",
                "technique_id": "T1021.002",
                "source_ip": "10.42.88.15",
                "destination_ip": "10.42.10.20",
                "hostname": "srv-db-prod-01.corp.internal",
                "username": "svc-backup-admin",
            },
        },
        "investigation_result": {
            "detection_event_id": event_id,
            "correlation_id": correlation_id,
            "investigated_at": timestamp_iso,
            "telemetry": {
                "event_frequency": 17,
                "endpoints_touched": 4,
                "endpoint_class": EndpointClass.DATABASE_SERVER.value,
                "historical_incident_count": 3,
                "severity_hint": 80.0,
            },
            "touched_endpoints_detail": [
                {
                    "endpoint_id": "srv-db-prod-01.corp.internal",
                    "endpoint_class": EndpointClass.DATABASE_SERVER.value,
                    "ip_address": "10.42.10.20",
                    "is_compromised": True,
                },
                {
                    "endpoint_id": "dc-auth-prod-01.corp.internal",
                    "endpoint_class": EndpointClass.DOMAIN_CONTROLLER.value,
                    "ip_address": "10.42.10.5",
                    "is_compromised": False,
                },
            ],
            "mitre_attack_techniques": ["T1078", "T1021.002"],
            "evidence_summary": {
                "corroborated_events": 17,
                "source_artifact": "edr-process-lineage-smb",
                "lateral_hops": 4,
                "privilege_elevation_observed": True,
            },
        },
    }


@pytest_asyncio.fixture
async def e2e_runtime() -> AsyncGenerator[dict[str, Any], None]:
    """
    Bind to real PostgreSQL & Redis when `DATABASE_URL` and `REDIS_URL` are
    configured; otherwise run against in-process SQLAlchemy-aware doubles.
    """
    db_url_env = os.getenv("DATABASE_URL")
    redis_url_env = os.getenv("REDIS_URL")

    if db_url_env and redis_url_env:
        engine = create_async_engine(
            _normalize_async_pg_url(db_url_env),
            echo=False,
            poolclass=NullPool,
            pool_pre_ping=True,
        )
        redis_client = aioredis.Redis.from_url(
            redis_url_env,
            decode_responses=True,
            socket_connect_timeout=2.0,
            socket_timeout=2.0,
        )
        await _ensure_schema_and_trigger(engine)
        session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
            bind=engine,
            class_=AsyncSession,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )
        async with session_factory() as setup_session:
            await _truncate_and_seed_baseline(setup_session)
        await redis_client.flushdb()

        async def _override_db() -> AsyncGenerator[AsyncSession, None]:
            async with session_factory() as session:
                try:
                    yield session
                    await session.commit()
                except Exception:
                    await session.rollback()
                    raise

        async def _override_redis() -> AsyncGenerator[aioredis.Redis, None]:
            yield redis_client

        app.dependency_overrides[get_db_session] = _override_db
        app.dependency_overrides[get_redis_client] = _override_redis
        try:
            yield {
                "mode": "live_postgres_redis",
                "session_factory": session_factory,
                "redis": redis_client,
            }
        finally:
            app.dependency_overrides.clear()
            with contextlib.suppress(Exception):
                async with session_factory() as cleanup_session:
                    await _truncate_and_seed_baseline(cleanup_session)
                await redis_client.flushdb()
            await redis_client.aclose()
            await engine.dispose()
    else:
        in_memory_db = _MultiTenantInMemoryAsyncSession(_build_seed_policy())
        in_memory_redis = _InMemoryAsyncRedis()
        in_process_factory = _InProcessSessionFactory(in_memory_db)

        async def _override_mem_db() -> AsyncGenerator[Any, None]:
            yield in_memory_db

        async def _override_mem_redis() -> AsyncGenerator[Any, None]:
            yield in_memory_redis

        app.dependency_overrides[get_db_session] = _override_mem_db
        app.dependency_overrides[get_redis_client] = _override_mem_redis
        try:
            yield {
                "mode": "in_process_doubles",
                "session_factory": in_process_factory,
                "redis": in_memory_redis,
            }
        finally:
            app.dependency_overrides.clear()


class TestV1EndToEndLifecycle:
    """Full synthetic V1 lifecycle test from ingestion through queued containment."""

    async def test_complete_v1_lifecycle_flow(
        self,
        e2e_runtime: dict[str, Any],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        session_factory = e2e_runtime["session_factory"]

        alpha_token = _issue_token(
            sub="analyst-alpha-l2",
            tenant_id="tenant_alpha",
            roles=["ROLE_SOC_ANALYST_L2"],
            scopes=[
                "assessments:read",
                "assessments:write",
                "assessments:contain",
            ],
        )
        beta_token = _issue_token(
            sub="analyst-beta-l2",
            tenant_id="tenant_beta",
            roles=["ROLE_SOC_ANALYST_L2"],
            scopes=["assessments:read"],
        )

        payload = _synthetic_lateral_movement_payload()
        validated_request = V1RiskAssessmentRequest.model_validate(payload)
        assert 0.0 <= float(validated_request.detection_event.metrics.confidence) <= 1.0

        idempotency_key = f"e2e-v1-{uuid4()}"
        alpha_headers = {
            "Authorization": f"Bearer {alpha_token}",
            "Idempotency-Key": idempotency_key,
        }

        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            # ------------------------------------------------------------------
            # Stage 1: V1 Risk Assessment Submission
            # ------------------------------------------------------------------
            create_resp = await client.post(
                "/v1/risk-assessments",
                json=payload,
                headers=alpha_headers,
            )
            assert create_resp.status_code == 201, create_resp.text
            create_body = create_resp.json()

            # ------------------------------------------------------------------
            # Stage 2: Strict V1 Response Contract Verification
            # ------------------------------------------------------------------
            parsed_v1 = V1RiskAssessmentResponse.model_validate(create_body)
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
            assert set(create_body.keys()) == expected_keys
            assert UUID(create_body["assessment_id"])
            assert parsed_v1.risk_score == 86.5
            assert parsed_v1.rating == RiskCategory.CRITICAL
            assert parsed_v1.components.behavior == 90.0
            assert parsed_v1.components.frequency == 85.0
            assert parsed_v1.components.sensitivity == 95.0
            assert parsed_v1.components.history == 60.0
            assert parsed_v1.applied_policy.version == "risk-policy-2026-01"
            for leaked_internal in (
                "components_snapshot",
                "applied_policy_snapshot",
                "override_score",
                "override_rating",
                "detection_event_id",
                "explanation_id",
            ):
                assert leaked_internal not in create_body

            assessment_uuid = parsed_v1.assessment_id
            detection_uuid = parsed_v1.detection_id
            investigation_uuid = parsed_v1.investigation_id

            # ------------------------------------------------------------------
            # Stage 3: Direct Persistence & Immutable Audit Verification
            # ------------------------------------------------------------------
            async with session_factory() as db_check:
                assessments = (
                    (
                        await db_check.execute(
                            select(RiskAssessmentModel).where(
                                RiskAssessmentModel.assessment_id == assessment_uuid,
                                RiskAssessmentModel.tenant_id == "tenant_alpha",
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                assert len(assessments) == 1
                persisted_assessment = assessments[0]
                assert persisted_assessment.tenant_id == "tenant_alpha"
                assert float(persisted_assessment.risk_score) == 86.5
                assert persisted_assessment.rating == RiskCategory.CRITICAL
                assert persisted_assessment.containment_status is None

                persisted_detection = (
                    (
                        await db_check.execute(
                            select(DetectionModel).where(
                                DetectionModel.event_id == detection_uuid,
                                DetectionModel.tenant_id == "tenant_alpha",
                            )
                        )
                    )
                    .scalars()
                    .first()
                )
                assert persisted_detection is not None
                assert persisted_detection.confidence == Decimal("0.9")
                assert persisted_detection.source_ip == "10.42.88.15"

                persisted_investigation = (
                    (
                        await db_check.execute(
                            select(InvestigationModel).where(
                                InvestigationModel.investigation_id
                                == investigation_uuid,
                                InvestigationModel.tenant_id == "tenant_alpha",
                            )
                        )
                    )
                    .scalars()
                    .first()
                )
                assert persisted_investigation is not None
                assert persisted_investigation.event_frequency == 17
                assert persisted_investigation.endpoints_touched == 4
                assert (
                    persisted_investigation.dominant_endpoint_class
                    == EndpointClass.DATABASE_SERVER
                )
                assert len(persisted_investigation.touched_endpoints_detail) == 2

                creation_audits = (
                    (
                        await db_check.execute(
                            select(AuditLogModel).where(
                                AuditLogModel.assessment_id == assessment_uuid,
                                AuditLogModel.tenant_id == "tenant_alpha",
                                AuditLogModel.action == "RISK_ASSESSMENT_CREATED",
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                assert len(creation_audits) == 1
                assert creation_audits[0].actor == "analyst-alpha-l2"

            # ------------------------------------------------------------------
            # Stage 4: Idempotent Replay & Cross-Tenant Read Isolation
            # ------------------------------------------------------------------
            replay_resp = await client.post(
                "/v1/risk-assessments",
                json=payload,
                headers=alpha_headers,
            )
            assert replay_resp.status_code == 200, replay_resp.text
            assert replay_resp.json() == create_body

            async with session_factory() as db_check:
                count_val = (
                    await db_check.execute(
                        select(func.count(RiskAssessmentModel.assessment_id)).where(
                            RiskAssessmentModel.assessment_id == assessment_uuid
                        )
                    )
                ).scalar()
                assert int(count_val or 0) == 1

            alpha_get = await client.get(
                f"/v1/risk-assessments/{assessment_uuid}",
                headers={"Authorization": f"Bearer {alpha_token}"},
            )
            assert alpha_get.status_code == 200, alpha_get.text
            assert alpha_get.json()["assessment_id"] == str(assessment_uuid)
            assert alpha_get.json()["risk_score"] == 86.5

            beta_get = await client.get(
                f"/v1/risk-assessments/{assessment_uuid}",
                headers={"Authorization": f"Bearer {beta_token}"},
            )
            assert beta_get.status_code == 404

            # ------------------------------------------------------------------
            # Stage 5: Containment Handoff Execution (Zero Enforcement Calls)
            # ------------------------------------------------------------------
            def _forbid_sync_enforcement(*args: Any, **kwargs: Any) -> Any:
                raise AssertionError(
                    "Synchronous enforcement/network call must never run inside V1 API"
                )

            # Guard subprocess, module-level httpx calls, and any external
            # httpx.AsyncClient calls outside the in-process ASGI testserver.
            orig_async_request = httpx.AsyncClient.request

            async def _guard_external_async_http(
                client_self: httpx.AsyncClient,
                method: str,
                url: Any,
                *args: Any,
                **kwargs: Any,
            ) -> Any:
                parsed_url = httpx.URL(url)
                if parsed_url.host not in (None, "", "testserver"):
                    raise AssertionError(
                        f"External HTTP call forbidden in V1 containment path: {url}"
                    )
                return await orig_async_request(
                    client_self, method, url, *args, **kwargs
                )

            monkeypatch.setattr(httpx, "post", _forbid_sync_enforcement)
            monkeypatch.setattr(httpx, "request", _forbid_sync_enforcement)
            monkeypatch.setattr(
                httpx.AsyncClient, "request", _guard_external_async_http
            )
            monkeypatch.setattr(subprocess, "run", _forbid_sync_enforcement)
            monkeypatch.setattr(subprocess, "Popen", _forbid_sync_enforcement)

            contain_resp = await client.post(
                f"/v1/risk-assessments/{assessment_uuid}/actions/contain",
                json={
                    "action": "ISOLATE_HOST",
                    "target_host": "srv-db-prod-01.corp.internal",
                    "reason": (
                        "Verified SMB lateral movement targeting database server; "
                        "queuing SOAR host isolation handoff."
                    ),
                    "ticket_reference": "INC-2026-4410",
                },
                headers={"Authorization": f"Bearer {alpha_token}"},
            )
            assert contain_resp.status_code == 202, contain_resp.text
            contain_body = contain_resp.json()
            parsed_contain = V1ContainmentActionResponse.model_validate(contain_body)

            assert parsed_contain.assessment_id == assessment_uuid
            assert parsed_contain.tenant_id == "tenant_alpha"
            assert parsed_contain.action_type == "ISOLATE_HOST"
            assert parsed_contain.status == "QUEUED_FOR_CONTAINMENT"
            assert parsed_contain.enforcement_executed is False
            assert parsed_contain.execution_mode == "ASYNC_HANDOFF_ONLY"
            assert UUID(str(parsed_contain.queue_reference_id))
            assert parsed_contain.queued_at.tzinfo is not None
            assert "queued" in parsed_contain.message.lower()
            assert "no containment enforcement" in parsed_contain.message.lower()

            # ------------------------------------------------------------------
            # Stage 6: Post-Containment Persistence & Audit Trail Verification
            # ------------------------------------------------------------------
            async with session_factory() as db_check:
                updated_assessment = (
                    (
                        await db_check.execute(
                            select(RiskAssessmentModel).where(
                                RiskAssessmentModel.assessment_id == assessment_uuid,
                                RiskAssessmentModel.tenant_id == "tenant_alpha",
                            )
                        )
                    )
                    .scalars()
                    .first()
                )
                assert updated_assessment is not None
                assert updated_assessment.containment_status == "QUEUED_FOR_CONTAINMENT"
                assert (
                    updated_assessment.containment_queue_reference_id
                    == parsed_contain.queue_reference_id
                )
                assert updated_assessment.containment_action_type == "ISOLATE_HOST"
                assert updated_assessment.containment_requested_by == "analyst-alpha-l2"

                handoff_audits = (
                    (
                        await db_check.execute(
                            select(AuditLogModel).where(
                                AuditLogModel.assessment_id == assessment_uuid,
                                AuditLogModel.tenant_id == "tenant_alpha",
                                AuditLogModel.action == "CONTAINMENT_HANDOFF_QUEUED",
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                assert len(handoff_audits) == 1
                assert handoff_audits[0].details["enforcement_executed"] is False
                assert (
                    handoff_audits[0].details["execution_mode"] == "ASYNC_HANDOFF_ONLY"
                )

            post_contain_get = await client.get(
                f"/v1/risk-assessments/{assessment_uuid}",
                headers={"Authorization": f"Bearer {alpha_token}"},
            )
            assert post_contain_get.status_code == 200
            handoff_meta = post_contain_get.json()["metadata"]["containment_handoff"]
            assert handoff_meta["status"] == "QUEUED_FOR_CONTAINMENT"
            assert handoff_meta["queue_reference_id"] == str(
                parsed_contain.queue_reference_id
            )
            assert handoff_meta["enforcement_executed"] is False
            assert handoff_meta["execution_mode"] == "ASYNC_HANDOFF_ONLY"
