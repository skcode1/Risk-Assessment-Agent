"""
Unit tests for caller- and payload-bound idempotency (`app.core.idempotency`).

Covers:
1. Canonical SHA-256 payload hashing (key-order invariance, value & query-param sensitivity).
2. Caller-scoped Redis key derivation (`tenant_id:sub`) from verified JWT claims.
3. Atomic `SET NX EX` acquisition, replay of `COMPLETED` records, and immediate
   `IDEMPOTENCY_CONFLICT` rejection on payload hash mismatch.
4. Failed execution lock cleanup and clean retry recovery.
5. Concurrent identical coalescing (`asyncio.gather`) and concurrent conflict rejection.
6. Wait timeout expiration when an `IN_PROGRESS` lock never completes.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from redis.exceptions import TimeoutError as RedisTimeoutError
from sqlalchemy.exc import IntegrityError

from app.core.exceptions import IdempotencyConflictException
from app.core.idempotency import (
    IdempotencyManager,
    build_idempotency_redis_key,
    compute_canonical_payload_hash,
    derive_caller_scope,
)
from app.core.security import TokenClaims
from app.db.models.idempotency import IdempotencyRecordModel


class _InMemoryRedis:
    def __init__(self) -> None:
        self.store: dict[str, str] = {}
        self.ttls: dict[str, int | None] = {}

    async def set(
        self,
        key: str,
        value: str,
        ex: int | None = None,
        nx: bool = False,
    ) -> bool:
        if nx and key in self.store:
            return False
        self.store[key] = value
        self.ttls[key] = ex
        return True

    async def get(self, key: str) -> str | None:
        return self.store.get(key)

    async def delete(self, key: str) -> int:
        self.ttls.pop(key, None)
        return 1 if self.store.pop(key, None) is not None else 0


def _make_claims(
    *, sub: str = "user-1", tenant_id: str | None = "tenant-a"
) -> TokenClaims:
    now = datetime.now(UTC)
    return TokenClaims(
        sub=sub,
        tenant_id=tenant_id,
        roles=["ROLE_SECURITY_ADMIN"],
        scopes=["assessments:write"],
        iat=now,
        exp=now + timedelta(hours=1),
    )


class TestCanonicalHashingAndCallerScope:
    """Verify deterministic SHA-256 hashing and strict caller isolation."""

    def test_key_ordering_invariance(self) -> None:
        p1 = {
            "a": 1,
            "b": {"x": 10, "y": 20},
            "c": [1, 2, 3],
        }
        p2 = {
            "c": [1, 2, 3],
            "b": {"y": 20, "x": 10},
            "a": 1,
        }
        h1 = compute_canonical_payload_hash(p1, target_params={"policy_version": "v1"})
        h2 = compute_canonical_payload_hash(p2, target_params={"policy_version": "v1"})
        assert h1 == h2
        assert len(h1) == 64

    def test_payload_and_target_param_changes_alter_hash(self) -> None:
        base = {"confidence": 0.9, "nested": {"count": 5}}
        h_base = compute_canonical_payload_hash(
            base, target_params={"policy_version": "v1"}
        )
        h_mod_val = compute_canonical_payload_hash(
            {"confidence": 0.5, "nested": {"count": 5}},
            target_params={"policy_version": "v1"},
        )
        h_mod_param = compute_canonical_payload_hash(
            base, target_params={"policy_version": "v2"}
        )
        assert h_base != h_mod_val
        assert h_base != h_mod_param

    def test_caller_scope_isolates_tenants_and_users(self) -> None:
        key = "shared-key-001"
        k_t1_u1 = build_idempotency_redis_key(
            caller_scope=derive_caller_scope(_make_claims(sub="u1", tenant_id="t1")),
            idempotency_key=key,
        )
        k_t2_u1 = build_idempotency_redis_key(
            caller_scope=derive_caller_scope(_make_claims(sub="u1", tenant_id="t2")),
            idempotency_key=key,
        )
        k_t1_u2 = build_idempotency_redis_key(
            caller_scope=derive_caller_scope(_make_claims(sub="u2", tenant_id="t1")),
            idempotency_key=key,
        )
        assert k_t1_u1.startswith("idempotency:v1:")
        assert k_t1_u1.endswith(f":{key}")
        assert len({k_t1_u1, k_t2_u1, k_t1_u2}) == 3


@pytest.mark.asyncio
class TestIdempotencyManagerLifecycle:
    """Verify atomic locking, conflict rejection, failure recovery, and coalescing."""

    async def test_replay_returns_cached_without_reexecuting(self) -> None:
        redis = _InMemoryRedis()
        mgr = IdempotencyManager(redis)
        claims = _make_claims()
        calls = 0

        async def _op() -> tuple[int, dict[str, Any]]:
            nonlocal calls
            calls += 1
            return 201, {"assessment_id": "abc-123", "risk_score": 83.5}

        first = await mgr.execute(
            claims=claims,
            idempotency_key="retry-key",
            payload={"confidence": 0.9},
            operation=_op,
        )
        second = await mgr.execute(
            claims=claims,
            idempotency_key="retry-key",
            payload={"confidence": 0.9},
            operation=_op,
        )

        assert calls == 1
        assert first.replayed is False
        assert second.replayed is True
        assert first.response_body == second.response_body

    async def test_reused_key_with_different_payload_raises_conflict_and_preserves_cache(
        self,
    ) -> None:
        redis = _InMemoryRedis()
        mgr = IdempotencyManager(redis)
        claims = _make_claims()

        async def _op() -> tuple[int, dict[str, Any]]:
            return 201, {"assessment_id": "orig-1"}

        await mgr.execute(
            claims=claims,
            idempotency_key="conflict-key",
            payload={"confidence": 0.9},
            operation=_op,
        )

        with pytest.raises(IdempotencyConflictException) as exc_info:
            await mgr.execute(
                claims=claims,
                idempotency_key="conflict-key",
                payload={"confidence": 0.5},
                operation=_op,
            )

        assert exc_info.value.status_code == 409
        assert exc_info.value.error_code == "IDEMPOTENCY_CONFLICT"

        # Original cached entry must remain intact
        replay = await mgr.execute(
            claims=claims,
            idempotency_key="conflict-key",
            payload={"confidence": 0.9},
            operation=_op,
        )
        assert replay.replayed is True
        assert replay.response_body == {"assessment_id": "orig-1"}

    async def test_transient_failure_releases_lock_for_clean_retry(self) -> None:
        redis = _InMemoryRedis()
        mgr = IdempotencyManager(redis)
        claims = _make_claims()
        attempt = 0

        async def _flaky_op() -> tuple[int, dict[str, Any]]:
            nonlocal attempt
            attempt += 1
            if attempt == 1:
                raise RuntimeError("transient DB blip")
            return 201, {"assessment_id": "recovered-1"}

        with pytest.raises(RuntimeError, match="transient DB blip"):
            await mgr.execute(
                claims=claims,
                idempotency_key="flaky-key",
                payload={"confidence": 0.9},
                operation=_flaky_op,
            )

        assert redis.store == {}

        recovered = await mgr.execute(
            claims=claims,
            idempotency_key="flaky-key",
            payload={"confidence": 0.9},
            operation=_flaky_op,
        )
        assert attempt == 2
        assert recovered.replayed is False
        assert recovered.response_body == {"assessment_id": "recovered-1"}

    async def test_concurrent_identical_requests_coalesce_to_single_execution(
        self,
    ) -> None:
        redis = _InMemoryRedis()
        mgr = IdempotencyManager(redis, wait_timeout_seconds=2.0)
        claims = _make_claims()
        executions = 0

        async def _slow_op() -> tuple[int, dict[str, Any]]:
            nonlocal executions
            executions += 1
            await asyncio.sleep(0.06)
            return 201, {"assessment_id": "coalesced-1"}

        results = await asyncio.gather(
            *[
                mgr.execute(
                    claims=claims,
                    idempotency_key="gather-same",
                    payload={"a": 1, "b": 2},
                    operation=_slow_op,
                )
                for _ in range(10)
            ]
        )

        assert executions == 1
        assert sum(1 for r in results if not r.replayed) == 1
        assert sum(1 for r in results if r.replayed) == 9
        assert all(r.response_body == {"assessment_id": "coalesced-1"} for r in results)

    async def test_concurrent_conflicting_requests_reject_second_with_409(self) -> None:
        redis = _InMemoryRedis()
        mgr = IdempotencyManager(redis, wait_timeout_seconds=2.0)
        claims = _make_claims()

        async def _slow_op_a() -> tuple[int, dict[str, Any]]:
            await asyncio.sleep(0.05)
            return 201, {"assessment_id": "winner-a"}

        async def _slow_op_b() -> tuple[int, dict[str, Any]]:
            return 201, {"assessment_id": "loser-b"}

        res_a, res_b = await asyncio.gather(
            mgr.execute(
                claims=claims,
                idempotency_key="gather-conflict",
                payload={"confidence": 0.9},
                operation=_slow_op_a,
            ),
            mgr.execute(
                claims=claims,
                idempotency_key="gather-conflict",
                payload={"confidence": 0.4},
                operation=_slow_op_b,
            ),
            return_exceptions=True,
        )

        assert not isinstance(res_a, Exception)
        assert isinstance(res_b, IdempotencyConflictException)
        assert res_b.status_code == 409
        assert res_b.error_code == "IDEMPOTENCY_CONFLICT"

    async def test_in_progress_timeout_raises_409(self) -> None:
        redis = _InMemoryRedis()
        mgr = IdempotencyManager(
            redis,
            wait_timeout_seconds=0.08,
            initial_poll_interval=0.02,
            max_poll_interval=0.04,
        )
        claims = _make_claims()
        payload = {"confidence": 0.9}
        redis_key = build_idempotency_redis_key(
            caller_scope=derive_caller_scope(claims),
            idempotency_key="stuck-key",
        )
        redis.store[redis_key] = json.dumps(
            {
                "state": "IN_PROGRESS",
                "payload_hash": compute_canonical_payload_hash(payload),
                "status_code": None,
                "response_body": None,
                "created_at": datetime.now(UTC).isoformat(),
            }
        )

        async def _never_runs() -> tuple[int, dict[str, Any]]:
            return 201, {}

        with pytest.raises(IdempotencyConflictException) as exc_info:
            await mgr.execute(
                claims=claims,
                idempotency_key="stuck-key",
                payload=payload,
                operation=_never_runs,
            )
        assert exc_info.value.status_code == 409


class _ScalarSeq:
    def __init__(self, row: Any | None) -> None:
        self._row = row

    def first(self) -> Any | None:
        return self._row


class _QueryRes:
    def __init__(self, row: Any | None) -> None:
        self._row = row

    def scalars(self) -> _ScalarSeq:
        return _ScalarSeq(self._row)


class _DurableIdempotencyDbDouble:
    """Minimal transactional DB double enforcing uq_idempotency_caller_endpoint_key."""

    def __init__(self) -> None:
        self.committed: list[IdempotencyRecordModel] = []
        self.pending: list[IdempotencyRecordModel] = []

    def add(self, obj: Any) -> None:
        if isinstance(obj, IdempotencyRecordModel):
            self.pending.append(obj)

    async def execute(self, statement: Any) -> _QueryRes:
        from tests.security.test_tenant_isolation import _eval_sql_expr

        whereclause = getattr(statement, "whereclause", None)
        matched = [r for r in self.committed if _eval_sql_expr(whereclause, r)]
        return _QueryRes(matched[0] if matched else None)

    async def flush(self) -> None:
        for obj in self.pending:
            for existing in self.committed:
                if (
                    existing.caller_scope_hash == obj.caller_scope_hash
                    and existing.endpoint == obj.endpoint
                    and existing.idempotency_key == obj.idempotency_key
                ):
                    raise IntegrityError(
                        "INSERT INTO idempotency_records",
                        {},
                        Exception("uq_idempotency_caller_endpoint_key"),
                    )

    async def commit(self) -> None:
        self.committed.extend(self.pending)
        self.pending.clear()

    async def rollback(self) -> None:
        self.pending.clear()


@pytest.mark.asyncio
class TestDurablePostgresIdempotencyLedger:
    """Verify dual-write elimination, DB fallback, and IntegrityError race recovery."""

    async def test_post_commit_redis_failure_recovers_from_postgres_ledger(
        self,
    ) -> None:
        class _FailMarkCompletedRedis(_InMemoryRedis):
            async def set(
                self,
                key: str,
                value: str,
                ex: int | None = None,
                nx: bool = False,
            ) -> bool:
                if not nx:
                    raise RedisTimeoutError("Simulated post-commit Redis SET timeout")
                return await super().set(key, value, ex=ex, nx=nx)

        redis = _FailMarkCompletedRedis()
        db = _DurableIdempotencyDbDouble()
        mgr = IdempotencyManager(redis, db_session=db)  # type: ignore[arg-type]
        claims = _make_claims(sub="dur-u1", tenant_id="tenant-dur")
        calls = 0

        async def _op() -> tuple[int, dict[str, Any]]:
            nonlocal calls
            calls += 1
            return 201, {"assessment_id": "11111111-1111-4111-8111-111111111111"}

        first = await mgr.execute(
            claims=claims,
            idempotency_key="post-commit-fail",
            payload={"confidence": 0.9},
            target_params={"route": "POST:/v1/risk-assessments"},
            endpoint="POST:/v1/risk-assessments",
            operation=_op,
        )
        assert first.replayed is False
        assert first.status_code == 201
        assert calls == 1
        assert len(db.committed) == 1
        # Lock must not remain orphaned after mark_completed failure
        assert redis.store == {}

        # Restore working Redis and retry -> recovers from durable Postgres ledger
        working_redis = _InMemoryRedis()
        mgr_retry = IdempotencyManager(working_redis, db_session=db)  # type: ignore[arg-type]
        second = await mgr_retry.execute(
            claims=claims,
            idempotency_key="post-commit-fail",
            payload={"confidence": 0.9},
            target_params={"route": "POST:/v1/risk-assessments"},
            endpoint="POST:/v1/risk-assessments",
            operation=_op,
        )
        assert calls == 1
        assert second.replayed is True
        assert second.status_code == 200
        assert second.response_body == {
            "assessment_id": "11111111-1111-4111-8111-111111111111"
        }
        # Redis cache was warmed on fallback read
        assert len(working_redis.store) == 1

    async def test_post_commit_redis_failure_then_mutated_payload_raises_409(
        self,
    ) -> None:
        class _FailMarkCompletedOnceRedis(_InMemoryRedis):
            def __init__(self) -> None:
                super().__init__()
                self.fail_write = True

            async def set(
                self,
                key: str,
                value: str,
                ex: int | None = None,
                nx: bool = False,
            ) -> bool:
                if not nx and self.fail_write:
                    self.fail_write = False
                    raise RedisTimeoutError("post-commit timeout")
                return await super().set(key, value, ex=ex, nx=nx)

        redis = _FailMarkCompletedOnceRedis()
        db = _DurableIdempotencyDbDouble()
        mgr = IdempotencyManager(redis, db_session=db)  # type: ignore[arg-type]
        claims = _make_claims(sub="dur-u2", tenant_id="tenant-dur")

        async def _op() -> tuple[int, dict[str, Any]]:
            return 201, {"assessment_id": "22222222-2222-4222-8222-222222222222"}

        await mgr.execute(
            claims=claims,
            idempotency_key="mutated-after-redis-fail",
            payload={"confidence": 0.9},
            target_params={"route": "POST:/v1/risk-assessments"},
            endpoint="POST:/v1/risk-assessments",
            operation=_op,
        )

        with pytest.raises(IdempotencyConflictException) as exc_info:
            await mgr.execute(
                claims=claims,
                idempotency_key="mutated-after-redis-fail",
                payload={"confidence": 0.3},
                target_params={"route": "POST:/v1/risk-assessments"},
                endpoint="POST:/v1/risk-assessments",
                operation=_op,
            )
        assert exc_info.value.status_code == 409
        assert exc_info.value.error_code == "IDEMPOTENCY_CONFLICT"

    async def test_unique_constraint_integrity_error_race_recovery(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from app.core.idempotency import IdempotencyAcquisition

        redis = _InMemoryRedis()
        db = _DurableIdempotencyDbDouble()
        mgr = IdempotencyManager(redis, db_session=db)  # type: ignore[arg-type]
        claims = _make_claims(sub="race-u1", tenant_id="tenant-race")

        async def _op_winner() -> tuple[int, dict[str, Any]]:
            return 201, {"assessment_id": "33333333-3333-4333-8333-333333333333"}

        await mgr.execute(
            claims=claims,
            idempotency_key="race-key",
            payload={"confidence": 0.9},
            target_params={"route": "POST:/v1/risk-assessments"},
            endpoint="POST:/v1/risk-assessments",
            operation=_op_winner,
        )

        # Simulate a racing worker bypassing both Redis AND initial DB lookup
        # (e.g. two concurrent inserts before either committed), hitting IntegrityError.
        async def _bypass_acquire(*args: Any, **kwargs: Any) -> IdempotencyAcquisition:
            return IdempotencyAcquisition(acquired=True)

        calls = 0

        async def _bypass_lookup(
            *args: Any, **kwargs: Any
        ) -> IdempotencyRecordModel | None:
            nonlocal calls
            calls += 1
            if calls == 1:
                return None  # Miss on pre-check
            return db.committed[0]  # Present after IntegrityError rollback

        monkeypatch.setattr(mgr, "acquire_or_wait", _bypass_acquire)
        monkeypatch.setattr(mgr, "_lookup_durable_record", _bypass_lookup)

        async def _op_loser() -> tuple[int, dict[str, Any]]:
            return 201, {"assessment_id": "44444444-4444-4444-8444-444444444444"}

        loser_outcome = await mgr.execute(
            claims=claims,
            idempotency_key="race-key",
            payload={"confidence": 0.9},
            target_params={"route": "POST:/v1/risk-assessments"},
            endpoint="POST:/v1/risk-assessments",
            operation=_op_loser,
        )
        assert loser_outcome.replayed is True
        assert loser_outcome.status_code == 200
        assert loser_outcome.response_body == {
            "assessment_id": "33333333-3333-4333-8333-333333333333"
        }
        assert len(db.committed) == 1

        # Also test conflict when losing race submitted a different payload
        calls = 0
        with pytest.raises(IdempotencyConflictException) as exc_info:
            await mgr.execute(
                claims=claims,
                idempotency_key="race-key",
                payload={"confidence": 0.2},
                target_params={"route": "POST:/v1/risk-assessments"},
                endpoint="POST:/v1/risk-assessments",
                operation=_op_loser,
            )
        assert exc_info.value.status_code == 409
