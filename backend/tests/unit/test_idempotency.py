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

from app.core.exceptions import IdempotencyConflictException
from app.core.idempotency import (
    IdempotencyManager,
    build_idempotency_redis_key,
    compute_canonical_payload_hash,
    derive_caller_scope,
)
from app.core.security import TokenClaims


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
