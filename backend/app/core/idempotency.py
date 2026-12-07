"""
Caller- and Payload-Bound Distributed Idempotency Coordinator.

Binds every `Idempotency-Key` to:
1. Verified authenticated caller scope (`tenant_id:sub`), hashed via SHA-256 so
   distinct callers/tenants cannot collide on or read each other's cached results.
2. Canonical SHA-256 digest of the validated request payload plus target query/path
   parameters (`json.dumps(..., sort_keys=True, separators=(",", ":"))`), so key
   reuse with any different payload or target parameters fails immediately with
   HTTP 409 Conflict (`IDEMPOTENCY_CONFLICT`).
3. Atomic `SET NX EX` lock acquisition with bounded exponential backoff coalescing
   for concurrent identical requests and automatic lock release on execution failure.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import RedisError
from redis.exceptions import TimeoutError as RedisTimeoutError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import (
    BaseAppException,
    GatewayTimeoutException,
    IdempotencyConflictException,
    ServiceUnavailableException,
)
from app.core.security import TokenClaims
from app.db.models.idempotency import IdempotencyRecordModel

logger = logging.getLogger(__name__)

IdempotencyConflictError = IdempotencyConflictException

DEFAULT_LOCK_TTL_SECONDS = 30
DEFAULT_RETENTION_TTL_SECONDS = 86_400  # 24 hours
DEFAULT_WAIT_TIMEOUT_SECONDS = 5.0
DEFAULT_INITIAL_POLL_INTERVAL = 0.02  # 20 ms
DEFAULT_MAX_POLL_INTERVAL = 0.10  # 100 ms


def derive_caller_scope(claims: TokenClaims) -> str:
    """
    Derive deterministic caller isolation scope strictly from verified JWT claims.
    Never trusts unverified request-body fields.
    """
    tenant = claims.tenant_id or "global"
    return f"{tenant}:{claims.sub}"


def hash_caller_scope(caller_scope: str) -> str:
    """Return hex SHA-256 digest of the canonical caller scope."""
    return hashlib.sha256(caller_scope.encode("utf-8")).hexdigest()


def build_idempotency_redis_key(*, caller_scope: str, idempotency_key: str) -> str:
    """Build the caller-scoped Redis key `idempotency:v1:{sha256(caller_scope)}:{key}`."""
    caller_hash = hash_caller_scope(caller_scope)
    return f"idempotency:v1:{caller_hash}:{idempotency_key}"


def compute_canonical_payload_hash(
    payload: BaseModel | Mapping[str, Any],
    *,
    target_params: Mapping[str, Any] | None = None,
) -> str:
    """
    Compute deterministic SHA-256 over the canonicalized payload and target parameters.

    Dictionary key ordering and JSON formatting whitespace do not affect the hash.
    """
    if isinstance(payload, BaseModel):
        payload_data: dict[str, Any] = payload.model_dump(mode="json")
    else:
        payload_data = dict(payload)

    canonical_envelope = {
        "payload": payload_data,
        "params": dict(target_params) if target_params else {},
    }
    canonical_json = json.dumps(
        canonical_envelope,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class IdempotencyAcquisition:
    """Result of atomic idempotency slot acquisition or cache lookup."""

    acquired: bool
    cached_status_code: int | None = None
    cached_response_body: Any = None


@dataclass(frozen=True, slots=True)
class IdempotencyOutcome:
    """Result returned by `IdempotencyManager.execute`."""

    replayed: bool
    status_code: int
    response_body: Any


def _translate_redis_error(
    exc: Exception, *, operation: str, idempotency_key: str
) -> BaseAppException:
    if isinstance(exc, (RedisTimeoutError, TimeoutError, asyncio.TimeoutError)):
        return GatewayTimeoutException(
            message=f"Redis {operation} timed out; retry request shortly.",
            error_code="CACHE_TIMEOUT",
            retry_after=2,
            context={"idempotency_key": idempotency_key},
        )
    return ServiceUnavailableException(
        message=f"Redis unavailable during {operation}; retry request shortly.",
        error_code="CACHE_UNAVAILABLE",
        retry_after=5,
        context={"idempotency_key": idempotency_key},
    )


def _serialize_response_body(response_body: Any) -> dict[str, Any]:
    if isinstance(response_body, BaseModel):
        return response_body.model_dump(mode="json")
    if isinstance(response_body, Mapping):
        return dict(response_body)
    return {"data": response_body}


def _extract_resource_id(serialized_body: Mapping[str, Any]) -> UUID:
    for field in ("assessment_id", "investigation_id", "policy_id", "resource_id"):
        raw = serialized_body.get(field)
        if raw is not None:
            try:
                return raw if isinstance(raw, UUID) else UUID(str(raw))
            except (ValueError, TypeError):
                pass
    return uuid4()


class IdempotencyManager:
    """
    Atomic idempotency coordinator combining Redis fast-path locking/caching
    with a durable PostgreSQL transactional idempotency ledger (`idempotency_records`).
    """

    def __init__(
        self,
        redis_client: Any,
        db_session: AsyncSession | None = None,
        *,
        lock_ttl_seconds: int = DEFAULT_LOCK_TTL_SECONDS,
        retention_ttl_seconds: int = DEFAULT_RETENTION_TTL_SECONDS,
        wait_timeout_seconds: float = DEFAULT_WAIT_TIMEOUT_SECONDS,
        initial_poll_interval: float = DEFAULT_INITIAL_POLL_INTERVAL,
        max_poll_interval: float = DEFAULT_MAX_POLL_INTERVAL,
    ) -> None:
        self.redis = redis_client
        self.db_session = db_session
        self.lock_ttl_seconds = lock_ttl_seconds
        self.retention_ttl_seconds = retention_ttl_seconds
        self.wait_timeout_seconds = wait_timeout_seconds
        self.initial_poll_interval = initial_poll_interval
        self.max_poll_interval = max_poll_interval

    async def acquire_or_wait(
        self,
        *,
        redis_key: str,
        idempotency_key: str,
        payload_hash: str,
    ) -> IdempotencyAcquisition:
        """
        Atomically acquire an `IN_PROGRESS` slot, detect payload mismatches,
        return cached `COMPLETED` records, or coalesce concurrent identical
        requests via bounded exponential backoff.
        """
        deadline = time.monotonic() + self.wait_timeout_seconds
        poll_interval = self.initial_poll_interval

        while True:
            in_progress_record = json.dumps(
                {
                    "state": "IN_PROGRESS",
                    "payload_hash": payload_hash,
                    "status_code": None,
                    "response_body": None,
                    "created_at": datetime.now(UTC).isoformat(),
                },
                separators=(",", ":"),
                ensure_ascii=False,
            )

            try:
                acquired = await self.redis.set(
                    redis_key,
                    in_progress_record,
                    ex=self.lock_ttl_seconds,
                    nx=True,
                )
            except (
                RedisTimeoutError,
                RedisConnectionError,
                RedisError,
                TimeoutError,
                OSError,
                ConnectionError,
            ) as exc:
                raise _translate_redis_error(
                    exc,
                    operation="idempotency lock acquisition",
                    idempotency_key=idempotency_key,
                ) from exc
            if acquired:
                return IdempotencyAcquisition(acquired=True)

            try:
                raw_existing = await self.redis.get(redis_key)
            except (
                RedisTimeoutError,
                RedisConnectionError,
                RedisError,
                TimeoutError,
                OSError,
                ConnectionError,
            ) as exc:
                raise _translate_redis_error(
                    exc,
                    operation="idempotency lock inspection",
                    idempotency_key=idempotency_key,
                ) from exc
            if raw_existing is None:
                if time.monotonic() >= deadline:
                    raise IdempotencyConflictException(
                        idempotency_key=idempotency_key,
                        message=(
                            "Idempotency lock contended and wait timeout expired; "
                            "retry request shortly."
                        ),
                        error_code="IDEMPOTENCY_CONFLICT",
                        retry_after=1,
                    )
                continue

            try:
                record = json.loads(raw_existing)
            except (TypeError, ValueError) as exc:
                raise IdempotencyConflictException(
                    idempotency_key=idempotency_key,
                    message="Corrupted idempotency record encountered.",
                    error_code="IDEMPOTENCY_CONFLICT",
                ) from exc

            if record.get("payload_hash") != payload_hash:
                raise IdempotencyConflictException(
                    idempotency_key=idempotency_key,
                    message="Idempotency-Key was already used with a different request payload.",
                    error_code="IDEMPOTENCY_CONFLICT",
                    context={
                        "stored_payload_hash": record.get("payload_hash"),
                        "incoming_payload_hash": payload_hash,
                    },
                )

            if record.get("state") == "COMPLETED":
                return IdempotencyAcquisition(
                    acquired=False,
                    cached_status_code=int(record["status_code"]),
                    cached_response_body=record["response_body"],
                )

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise IdempotencyConflictException(
                    idempotency_key=idempotency_key,
                    message=(
                        "Request with this Idempotency-Key is still processing; "
                        "retry shortly."
                    ),
                    error_code="IDEMPOTENCY_CONFLICT",
                    retry_after=1,
                )

            await asyncio.sleep(min(poll_interval, remaining))
            poll_interval = min(poll_interval * 1.5, self.max_poll_interval)

    async def mark_completed(
        self,
        *,
        redis_key: str,
        payload_hash: str,
        status_code: int,
        response_body: Any,
    ) -> None:
        """Persist the completed idempotency record with the retention TTL."""
        serialized_body = (
            response_body.model_dump(mode="json")
            if isinstance(response_body, BaseModel)
            else response_body
        )
        completed_record = json.dumps(
            {
                "state": "COMPLETED",
                "payload_hash": payload_hash,
                "status_code": status_code,
                "response_body": serialized_body,
                "created_at": datetime.now(UTC).isoformat(),
            },
            separators=(",", ":"),
            ensure_ascii=False,
        )
        try:
            await self.redis.set(
                redis_key,
                completed_record,
                ex=self.retention_ttl_seconds,
            )
        except (
            RedisTimeoutError,
            RedisConnectionError,
            RedisError,
            TimeoutError,
            OSError,
            ConnectionError,
        ) as exc:
            await self.release(redis_key=redis_key)
            raise _translate_redis_error(
                exc,
                operation="idempotency completion cache write",
                idempotency_key=redis_key.rsplit(":", 1)[-1],
            ) from exc

    async def release(self, *, redis_key: str) -> None:
        """Delete an in-flight lock on failure so safe client retries can proceed."""
        try:
            await self.redis.delete(redis_key)
        except (
            RedisTimeoutError,
            RedisConnectionError,
            RedisError,
            TimeoutError,
            OSError,
            ConnectionError,
        ) as exc:
            logger.warning(
                "Best-effort idempotency lock release failed for %s: %s",
                redis_key,
                exc,
            )

    async def _lookup_durable_record(
        self,
        db_session: AsyncSession,
        *,
        caller_scope_hash: str,
        endpoint: str,
        idempotency_key: str,
    ) -> IdempotencyRecordModel | None:
        """Fetch an existing committed idempotency ledger row from PostgreSQL."""
        stmt = select(IdempotencyRecordModel).where(
            IdempotencyRecordModel.caller_scope_hash == caller_scope_hash,
            IdempotencyRecordModel.endpoint == endpoint,
            IdempotencyRecordModel.idempotency_key == idempotency_key,
        )
        result = await db_session.execute(stmt)
        return result.scalars().first()

    async def _best_effort_mark_completed(
        self,
        *,
        redis_key: str,
        payload_hash: str,
        status_code: int,
        response_body: Any,
        endpoint: str,
        idempotency_key: str,
    ) -> None:
        """
        Best-effort post-commit Redis cache completion.
        Never raises when PostgreSQL has already committed durably; releases
        the in-flight lock so subsequent retries fall back cleanly to Postgres.
        """
        try:
            await self.mark_completed(
                redis_key=redis_key,
                payload_hash=payload_hash,
                status_code=status_code,
                response_body=response_body,
            )
        except Exception as exc:
            logger.warning(
                "idempotency_redis_cache_write_failed key=%s endpoint=%s: %s",
                idempotency_key,
                endpoint,
                exc,
            )
            await self.release(redis_key=redis_key)

    async def execute(
        self,
        *,
        claims: TokenClaims,
        idempotency_key: str,
        payload: BaseModel | Mapping[str, Any],
        operation: Callable[[], Awaitable[tuple[int, Any]]],
        target_params: Mapping[str, Any] | None = None,
        db_session: AsyncSession | None = None,
        endpoint: str | None = None,
        resource_id_extractor: Callable[[Any], UUID] | None = None,
    ) -> IdempotencyOutcome:
        """
        Coordinate full exactly-once idempotent execution for an authenticated
        caller and payload using Redis as fast-path lock/cache and PostgreSQL
        `idempotency_records` as the durable transactional source of truth.
        """
        active_db = db_session if db_session is not None else self.db_session
        caller_scope = derive_caller_scope(claims)
        caller_scope_hash = hash_caller_scope(caller_scope)
        redis_key = build_idempotency_redis_key(
            caller_scope=caller_scope,
            idempotency_key=idempotency_key,
        )
        resolved_endpoint = endpoint or (
            str(target_params.get("route"))
            if target_params and "route" in target_params
            else "DEFAULT"
        )
        payload_hash = compute_canonical_payload_hash(
            payload,
            target_params=target_params,
        )

        acquisition = await self.acquire_or_wait(
            redis_key=redis_key,
            idempotency_key=idempotency_key,
            payload_hash=payload_hash,
        )
        if not acquisition.acquired:
            return IdempotencyOutcome(
                replayed=True,
                status_code=acquisition.cached_status_code or 200,
                response_body=acquisition.cached_response_body,
            )

        if active_db is None:
            try:
                status_code, response_body = await operation()
            except Exception:
                await self.release(redis_key=redis_key)
                raise

            await self.mark_completed(
                redis_key=redis_key,
                payload_hash=payload_hash,
                status_code=status_code,
                response_body=response_body,
            )
            return IdempotencyOutcome(
                replayed=False,
                status_code=status_code,
                response_body=response_body,
            )

        # Durable DB fallback check on Redis cache miss before executing logic.
        try:
            existing = await self._lookup_durable_record(
                active_db,
                caller_scope_hash=caller_scope_hash,
                endpoint=resolved_endpoint,
                idempotency_key=idempotency_key,
            )
        except Exception:
            await self.release(redis_key=redis_key)
            raise

        if existing is not None:
            if existing.payload_hash != payload_hash:
                await self.release(redis_key=redis_key)
                raise IdempotencyConflictException(
                    idempotency_key=idempotency_key,
                    message="Idempotency-Key was already used with a different request payload.",
                    error_code="IDEMPOTENCY_CONFLICT",
                    context={
                        "stored_payload_hash": existing.payload_hash,
                        "incoming_payload_hash": payload_hash,
                    },
                )
            await self._best_effort_mark_completed(
                redis_key=redis_key,
                payload_hash=payload_hash,
                status_code=existing.status_code,
                response_body=existing.response_body,
                endpoint=resolved_endpoint,
                idempotency_key=idempotency_key,
            )
            return IdempotencyOutcome(
                replayed=True,
                status_code=200,
                response_body=existing.response_body,
            )

        # Execute operation + write IdempotencyRecordModel in one ACID transaction.
        try:
            status_code, response_body = await operation()
            serialized_body = _serialize_response_body(response_body)
            resolved_resource_id = (
                resource_id_extractor(response_body)
                if resource_id_extractor is not None
                else _extract_resource_id(serialized_body)
            )
            now = datetime.now(UTC)
            durable_record = IdempotencyRecordModel(
                tenant_id=claims.tenant_id,
                caller_scope_hash=caller_scope_hash,
                idempotency_key=idempotency_key,
                endpoint=resolved_endpoint,
                payload_hash=payload_hash,
                resource_id=resolved_resource_id,
                status_code=status_code,
                response_body=serialized_body,
                created_at=now,
                expires_at=now + timedelta(seconds=self.retention_ttl_seconds),
            )
            active_db.add(durable_record)
            await active_db.flush()
            await active_db.commit()
        except IntegrityError as exc:
            await active_db.rollback()
            winner = await self._lookup_durable_record(
                active_db,
                caller_scope_hash=caller_scope_hash,
                endpoint=resolved_endpoint,
                idempotency_key=idempotency_key,
            )
            if winner is None:
                await self.release(redis_key=redis_key)
                raise
            if winner.payload_hash != payload_hash:
                await self.release(redis_key=redis_key)
                raise IdempotencyConflictException(
                    idempotency_key=idempotency_key,
                    message="Idempotency-Key was already used with a different request payload.",
                    error_code="IDEMPOTENCY_CONFLICT",
                    context={
                        "stored_payload_hash": winner.payload_hash,
                        "incoming_payload_hash": payload_hash,
                    },
                ) from exc
            await self._best_effort_mark_completed(
                redis_key=redis_key,
                payload_hash=payload_hash,
                status_code=winner.status_code,
                response_body=winner.response_body,
                endpoint=resolved_endpoint,
                idempotency_key=idempotency_key,
            )
            return IdempotencyOutcome(
                replayed=True,
                status_code=200,
                response_body=winner.response_body,
            )
        except Exception:
            await active_db.rollback()
            await self.release(redis_key=redis_key)
            raise

        # Postgres transaction is durably committed; Redis cache write is best-effort.
        await self._best_effort_mark_completed(
            redis_key=redis_key,
            payload_hash=payload_hash,
            status_code=status_code,
            response_body=response_body,
            endpoint=resolved_endpoint,
            idempotency_key=idempotency_key,
        )
        return IdempotencyOutcome(
            replayed=False,
            status_code=status_code,
            response_body=response_body,
        )
