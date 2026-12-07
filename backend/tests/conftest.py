"""
Pytest Configuration and Shared Fixtures.
Provides async database session, Redis client, and dependency overrides for integration tests.
"""

import contextlib
import os
from collections.abc import AsyncGenerator
from typing import Any

import pytest
import pytest_asyncio
import redis.asyncio as aioredis
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool
from testcontainers.postgres import PostgresContainer
from testcontainers.redis import RedisContainer

# Import ORM models so all tables and relationships are registered
import app.db.models.assessment
import app.db.models.audit
import app.db.models.detection
import app.db.models.explanation
import app.db.models.idempotency
import app.db.models.investigation
import app.db.models.policy  # noqa: F401

# Import ORM models so all tables and relationships are registered
from app.core.config import settings
from app.core.database import Base, get_db_session
from app.core.redis import get_redis_client

# ---------------------------------------------------------------------------
# Container / Environment DB & Redis resolution (CI + local + Testcontainers)
# ---------------------------------------------------------------------------


def _normalize_async_pg_url(url: str) -> str:
    if url.startswith("postgresql+psycopg2://"):
        return url.replace("postgresql+psycopg2://", "postgresql+asyncpg://", 1)
    if url.startswith("postgresql://"):
        return url.replace("postgresql://", "postgresql+asyncpg://", 1)
    if url.startswith("postgres://"):
        return url.replace("postgres://", "postgresql+asyncpg://", 1)
    if not url.startswith("postgresql+asyncpg://"):
        raise ValueError(
            f"Unsupported PostgreSQL test URL scheme: {url.split('://')[0]}"
        )
    return url


@pytest.fixture(scope="module")
def postgres_container() -> PostgresContainer | None:
    """Provide PostgreSQL container unless DATABASE_URL is preconfigured."""
    if os.getenv("DATABASE_URL"):
        yield None
        return

    try:
        container = PostgresContainer("postgres:16-alpine")
        container.start()
    except Exception as exc:
        pytest.skip(f"PostgreSQL unavailable (set DATABASE_URL or start Docker): {exc}")
        return

    try:
        yield container
    finally:
        container.stop()


@pytest.fixture(scope="module")
def redis_container() -> RedisContainer | None:
    """Provide Redis container unless REDIS_URL is preconfigured."""
    if os.getenv("REDIS_URL"):
        yield None
        return

    try:
        container = RedisContainer("redis:7.2-alpine")
        container.start()
    except Exception as exc:
        pytest.skip(f"Redis unavailable (set REDIS_URL or start Docker): {exc}")
        return

    try:
        yield container
    finally:
        container.stop()


def _resolve_database_url(postgres_container: PostgresContainer | None) -> str:
    env_url = os.getenv("DATABASE_URL")
    if env_url:
        return _normalize_async_pg_url(env_url)
    if postgres_container is None:
        pytest.skip("PostgreSQL container unavailable and DATABASE_URL not set.")
    return _normalize_async_pg_url(postgres_container.get_connection_url())


def _resolve_redis_url(redis_container: RedisContainer | None) -> str:
    env_url = os.getenv("REDIS_URL")
    if env_url:
        return env_url
    if redis_container is None:
        pytest.skip("Redis container unavailable and REDIS_URL not set.")
    host = redis_container.get_container_host_ip()
    port = int(redis_container.get_exposed_port(6379))
    return f"redis://{host}:{port}/0"


async def _ensure_schema_and_trigger(engine: AsyncEngine) -> None:
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
        await connection.execute(
            text("""
            CREATE OR REPLACE FUNCTION trg_enforce_audit_logs_append_only()
            RETURNS TRIGGER LANGUAGE plpgsql AS $func$
            BEGIN
                RAISE EXCEPTION 'audit_logs is an append-only ledger: % operations are prohibited', TG_OP
                USING ERRCODE = '55000';
            END;
            $func$;
            """)
        )
        await connection.execute(
            text("DROP TRIGGER IF EXISTS trg_audit_logs_append_only ON audit_logs;")
        )
        await connection.execute(
            text("""
            CREATE TRIGGER trg_audit_logs_append_only
            BEFORE UPDATE OR DELETE ON audit_logs
            FOR EACH ROW
            EXECUTE FUNCTION trg_enforce_audit_logs_append_only();
            """)
        )


async def _truncate_and_seed_baseline(session: AsyncSession) -> None:
    from app.db.models.policy import PolicyModel
    from app.domain.models.policy import RiskPolicy

    await session.execute(
        text(
            "TRUNCATE TABLE audit_logs, risk_explanations, idempotency_records, "
            "risk_assessments, investigations, detections RESTART IDENTITY CASCADE;"
        )
    )
    await session.execute(
        delete(PolicyModel).where(PolicyModel.version != "risk-policy-2026-01")
    )
    existing = (
        (
            await session.execute(
                select(PolicyModel).where(PolicyModel.version == "risk-policy-2026-01")
            )
        )
        .scalars()
        .first()
    )
    if existing is None:
        domain_policy = RiskPolicy.create_spec_default(version="risk-policy-2026-01")
        endpoint_class_weights = {
            endpoint_class.value: float(weight)
            for endpoint_class, weight in domain_policy.endpoint_class_weights.items()
        }
        policy_model = PolicyModel(
            tenant_id=None,
            name=domain_policy.name,
            version=domain_policy.version,
            description=domain_policy.description,
            is_active=True,
            weight_behavior=domain_policy.weights.behavior,
            weight_frequency=domain_policy.weights.frequency,
            weight_sensitivity=domain_policy.weights.sensitivity,
            weight_history=domain_policy.weights.history,
            thresholds_config=domain_policy.thresholds.to_dict(),
            endpoint_class_weights=endpoint_class_weights,
            metadata_info={
                "seeded_by": "tests.conftest",
                "authoritative_spec": True,
            },
            created_by="system:test",
            created_at=domain_policy.created_at,
            updated_at=domain_policy.updated_at,
        )
        session.add(policy_model)
    elif not existing.is_active:
        existing.is_active = True
    await session.commit()


# ---------------------------------------------------------------------------
# Database fixtures
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture
async def db_session_factory(
    postgres_container: PostgresContainer | None,
) -> AsyncGenerator[async_sessionmaker[AsyncSession], None]:
    """Provide an isolated async session factory bound to DATABASE_URL or Testcontainers."""
    using_external_db = bool(os.getenv("DATABASE_URL"))
    database_url = _resolve_database_url(postgres_container)
    engine = create_async_engine(
        database_url,
        echo=False,
        poolclass=NullPool,
        pool_pre_ping=True,
    )

    try:
        try:
            await _ensure_schema_and_trigger(engine)
        except Exception as exc:
            pytest.skip(f"PostgreSQL unreachable at configured DATABASE_URL: {exc}")
            return

        session_factory = async_sessionmaker(
            bind=engine,
            class_=AsyncSession,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )

        async with session_factory() as setup_session:
            await _truncate_and_seed_baseline(setup_session)

        yield session_factory

    finally:
        with contextlib.suppress(Exception):
            if using_external_db:
                async with session_factory() as cleanup_session:
                    await cleanup_session.execute(
                        text(
                            "TRUNCATE TABLE audit_logs, risk_explanations, idempotency_records, "
                            "risk_assessments, investigations, detections RESTART IDENTITY CASCADE;"
                        )
                    )
                    await cleanup_session.commit()
            else:
                async with engine.begin() as connection:
                    await connection.run_sync(Base.metadata.drop_all)
        await engine.dispose()


@pytest_asyncio.fixture
async def async_db_session(
    db_session_factory: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[AsyncSession, None]:
    """Provide an isolated per-test AsyncSession."""
    async with db_session_factory() as session:
        yield session


# ---------------------------------------------------------------------------
# Redis fixtures
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture
async def async_redis(
    redis_container: RedisContainer | None,
) -> AsyncGenerator[aioredis.Redis, None]:
    """Provide a clean async Redis client bound to REDIS_URL or Testcontainers."""
    redis_url = _resolve_redis_url(redis_container)
    client = aioredis.Redis.from_url(
        redis_url,
        decode_responses=True,
        socket_connect_timeout=2.0,
        socket_timeout=2.0,
    )

    try:
        try:
            await client.flushdb()
        except Exception as exc:
            pytest.skip(f"Redis unreachable at configured REDIS_URL: {exc}")
            return
        yield client
    finally:
        with contextlib.suppress(Exception):
            await client.flushdb()
        await client.aclose()


# ---------------------------------------------------------------------------
# Dependency override fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def override_get_db_session(db_session_factory: async_sessionmaker[AsyncSession]):
    """Override get_db_session with per-request isolated AsyncSession instances."""

    async def _override() -> AsyncGenerator[AsyncSession, None]:
        async with db_session_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    return _override


@pytest.fixture
def override_get_redis_client(async_redis: aioredis.Redis):
    """Override get_redis_client dependency with test Redis client."""

    async def _override() -> AsyncGenerator[aioredis.Redis, None]:
        yield async_redis

    return _override


# ---------------------------------------------------------------------------
# Authenticated API client fixture
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture
async def api_client(
    override_get_db_session,
    override_get_redis_client,
):
    """
    Create an authenticated ASGI test client with isolated dependencies.
    """
    from datetime import UTC, datetime

    import jwt
    from httpx import ASGITransport, AsyncClient

    from app.main import app

    previous_overrides = app.dependency_overrides.copy()

    app.dependency_overrides[get_db_session] = override_get_db_session
    app.dependency_overrides[get_redis_client] = override_get_redis_client

    now = datetime.now(UTC)

    # Use the secret from settings to ensure token validation works
    test_secret = settings.security.JWT_SECRET_KEY.get_secret_value()

    token = jwt.encode(
        {
            "sub": "00000000-0000-0000-0000-000000000001",
            "preferred_username": "integration_tester",
            "tenant_id": "tenant-default",
            "roles": [
                "ROLE_SECURITY_ADMIN",
                "ROLE_SOC_LEAD",
            ],
            "scope": (
                "assessments:read "
                "assessments:write "
                "assessments:override "
                "policies:read "
                "policies:admin"
            ),
            "iat": int(now.timestamp()),
            "exp": int(now.timestamp()) + 3600,
        },
        test_secret,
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
        app.dependency_overrides.update(previous_overrides)


# ---------------------------------------------------------------------------
# Environment fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def clean_env():
    """Ensure clean environment for each test."""
    # Clear test-specific env vars
    test_vars = [k for k in os.environ if k.startswith("TEST_")]
    old_values = {k: os.environ[k] for k in test_vars}
    for k in test_vars:
        del os.environ[k]

    yield

    # Restore
    for k, v in old_values.items():
        os.environ[k] = v


# ---------------------------------------------------------------------------
# Canonical test payload
# ---------------------------------------------------------------------------


@pytest.fixture
def canonical_spec_payload() -> dict[str, Any]:
    """Build the canonical risk-assessment request matching 6.3 spec."""
    from uuid import uuid4

    from app.domain.models.enums import (
        DetectionSeverity,
        DetectionSourceType,
        EndpointClass,
    )

    correlation_id = str(uuid4())
    event_id = str(uuid4())

    return {
        "detection_event": {
            "event_id": event_id,
            "correlation_id": correlation_id,
            "source_type": DetectionSourceType.EDR.value,
            "severity": DetectionSeverity.HIGH.value,
            "metrics": {
                "confidence": 0.9,
                "fidelity": 1.0,
                "rule_accuracy_hint": 95.0,
            },
            "context": {
                "rule_id": "RULE-INTEG-001",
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
                "source_artifact": "edr-telemetry-correlation",
            },
        },
    }
