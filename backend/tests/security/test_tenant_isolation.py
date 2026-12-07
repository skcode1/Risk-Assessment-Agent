"""
Multi-tenant isolation and intra-tenant RBAC security verification suite.

Exercises all tenant-scoped API endpoints (assessments, investigations, policies),
authentication claims validation, and repository queries using two completely
distinct tenant identities (``tenant_alpha`` and ``tenant_beta``) plus distinct
roles within the same tenant (viewer, analyst, admin).

Uses an in-process SQLAlchemy-expression-aware AsyncSession double so that
every ORM ``WHERE`` clause emitted by repositories and services is genuinely
evaluated against stored multi-tenant rows.
"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from typing import Any, Self
from uuid import uuid4

import jwt
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import Select, Update
from sqlalchemy.exc import IntegrityError

from app.core.config import settings
from app.core.database import get_db_session
from app.core.redis import get_redis_client
from app.db.models.assessment import RiskAssessmentModel
from app.db.models.audit import AuditLogModel
from app.db.models.detection import DetectionModel
from app.db.models.idempotency import IdempotencyRecordModel
from app.db.models.investigation import InvestigationModel
from app.db.models.policy import PolicyModel
from app.domain.models.enums import (
    DetectionSeverity,
    DetectionSourceType,
    EndpointClass,
    RiskCategory,
)
from app.domain.models.policy import RiskPolicy
from app.main import app

pytestmark = pytest.mark.asyncio


def _issue_jwt(
    *,
    sub: str,
    tenant_id: str | None,
    roles: list[str],
    scopes: list[str],
    username: str | None = None,
) -> str:
    """Signs a test JWT using configured application settings."""
    now = datetime.now(UTC)
    claims: dict[str, Any] = {
        "sub": sub,
        "preferred_username": username or sub,
        "roles": roles,
        "scope": " ".join(scopes),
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


def _eval_sql_expr(expr: Any, obj: Any) -> bool:
    """Evaluates SQLAlchemy BinaryExpression / BooleanClauseList predicates in memory."""
    if expr is None:
        return True

    clauses = getattr(expr, "clauses", None)
    if clauses is not None:
        op_name = getattr(expr.operator, "__name__", "")
        results = [_eval_sql_expr(c, obj) for c in clauses]
        return any(results) if "or_" in op_name else all(results)

    element = getattr(expr, "element", None)
    if element is not None and not hasattr(expr, "left"):
        return _eval_sql_expr(element, obj)

    left = getattr(expr, "left", None)
    right = getattr(expr, "right", None)
    if left is not None and right is not None:
        col_name = getattr(left, "key", None) or getattr(left, "name", None)
        if col_name is None or not hasattr(obj, col_name):
            return True
        val = getattr(obj, col_name)
        op_name = getattr(expr.operator, "__name__", "")
        if "Null" in type(right).__name__:
            right_val = None
        else:
            right_val = getattr(right, "value", right)
        if right_val is None and op_name in ("is_", "eq", "__eq__"):
            return val is None
        if right_val is None and op_name in ("is_not", "ne", "__ne__"):
            return val is not None
        if op_name in ("eq", "__eq__", "is_"):
            return bool(val == right_val)
        if op_name in ("ne", "__ne__", "is_not"):
            return bool(val != right_val)
        if op_name in ("ge", "__ge__"):
            return val is not None and val >= right_val
        if op_name in ("le", "__le__"):
            return val is not None and val <= right_val
        if op_name in ("gt", "__gt__"):
            return val is not None and val > right_val
        if op_name in ("lt", "__lt__"):
            return val is not None and val < right_val
        if op_name in ("in_op",):
            return val in right_val

    return True


class _FakeScalarSequence:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def first(self) -> Any | None:
        return self._rows[0] if self._rows else None

    def one_or_none(self) -> Any | None:
        return self._rows[0] if len(self._rows) == 1 else None

    def all(self) -> list[Any]:
        return list(self._rows)


class _FakeResult:
    def __init__(self, rows: list[Any] | None = None, scalar_val: Any = None) -> None:
        self._rows = rows or []
        self._scalar_val = scalar_val

    def scalars(self) -> _FakeScalarSequence:
        return _FakeScalarSequence(self._rows)

    def scalar(self) -> Any:
        return self._scalar_val

    def scalar_one(self) -> Any:
        return self._scalar_val

    def scalar_one_or_none(self) -> Any | None:
        if self._scalar_val is not None:
            return self._scalar_val
        return self._rows[0] if self._rows else None


class _MultiTenantInMemoryAsyncSession:
    """In-memory AsyncSession double enforcing SQLAlchemy WHERE predicates."""

    def __init__(self, seed_policy: PolicyModel) -> None:
        self.policies: list[PolicyModel] = [seed_policy]
        self.detections: list[DetectionModel] = []
        self.investigations: list[InvestigationModel] = []
        self.assessments: list[RiskAssessmentModel] = []
        self.audit_logs: list[AuditLogModel] = []
        self.idempotency_records: list[IdempotencyRecordModel] = []
        self._uncommitted: list[Any] = []

    def _bucket_for_model(self, model_cls: Any) -> list[Any]:
        mapping: dict[Any, list[Any]] = {
            PolicyModel: self.policies,
            DetectionModel: self.detections,
            InvestigationModel: self.investigations,
            RiskAssessmentModel: self.assessments,
            AuditLogModel: self.audit_logs,
            IdempotencyRecordModel: self.idempotency_records,
        }
        return mapping.get(model_cls, [])

    def _bucket_for_table(self, table_name: str) -> list[Any]:
        mapping: dict[str, list[Any]] = {
            "policies": self.policies,
            "risk_policies": self.policies,
            "detection_events": self.detections,
            "detections": self.detections,
            "investigation_results": self.investigations,
            "investigations": self.investigations,
            "risk_assessments": self.assessments,
            "audit_logs": self.audit_logs,
            "idempotency_records": self.idempotency_records,
        }
        return mapping.get(table_name, [])

    def add(self, obj: Any) -> None:
        self.add_all([obj])

    def add_all(self, instances: list[Any]) -> None:
        now = datetime.now(UTC)
        for obj in instances:
            if isinstance(obj, PolicyModel):
                if obj.policy_id is None:
                    obj.policy_id = uuid4()
                if obj.created_at is None:
                    obj.created_at = now
                if obj.updated_at is None:
                    obj.updated_at = now
                if obj not in self.policies:
                    self.policies.append(obj)
            elif isinstance(obj, DetectionModel):
                if obj.event_id is None:
                    obj.event_id = uuid4()
                if obj.created_at is None:
                    obj.created_at = now
                if obj not in self.detections:
                    self.detections.append(obj)
            elif isinstance(obj, InvestigationModel):
                if obj.investigation_id is None:
                    obj.investigation_id = uuid4()
                if obj.created_at is None:
                    obj.created_at = now
                if obj not in self.investigations:
                    self.investigations.append(obj)
            elif isinstance(obj, RiskAssessmentModel):
                if obj.assessment_id is None:
                    obj.assessment_id = uuid4()
                if obj.created_at is None:
                    obj.created_at = now
                if obj not in self.assessments:
                    self.assessments.append(obj)
            elif isinstance(obj, AuditLogModel):
                if obj.id is None:
                    obj.id = uuid4()
                if obj.created_at is None:
                    obj.created_at = now
                if obj not in self.audit_logs:
                    self.audit_logs.append(obj)
                    self._uncommitted.append(obj)
            elif isinstance(obj, IdempotencyRecordModel):
                if obj.id is None:
                    obj.id = uuid4()
                if obj.created_at is None:
                    obj.created_at = now
                if obj.expires_at is None:
                    obj.expires_at = now + timedelta(hours=24)
                for existing in self.idempotency_records:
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
                self.idempotency_records.append(obj)
                self._uncommitted.append(obj)

            if obj not in self._uncommitted and not isinstance(
                obj, (AuditLogModel, IdempotencyRecordModel)
            ):
                self._uncommitted.append(obj)

    async def flush(self) -> None:
        pass

    async def commit(self) -> None:
        self._uncommitted.clear()

    async def refresh(self, obj: Any) -> None:
        pass

    async def rollback(self) -> None:
        for obj in self._uncommitted:
            bucket = self._bucket_for_model(type(obj))
            if obj in bucket:
                bucket.remove(obj)
        self._uncommitted.clear()

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> _FakeResult:
        if isinstance(statement, Update):
            table_name = statement.table.name
            rows = self._bucket_for_table(table_name)
            matched = [r for r in rows if _eval_sql_expr(statement.whereclause, r)]
            for r in matched:
                for col_key, val_bind in statement._values.items():
                    col_name = getattr(col_key, "key", None) or str(col_key)
                    new_val = getattr(val_bind, "value", val_bind)
                    setattr(r, col_name, new_val)
            return _FakeResult(scalar_val=len(matched))

        if isinstance(statement, Select):
            col_descs = getattr(statement, "column_descriptions", [])
            whereclause = getattr(statement, "whereclause", None)
            if col_descs:
                entity = col_descs[0].get("entity")
                expr = col_descs[0].get("expr")
                # Handle SELECT count(...)
                if expr is not None and "count" in str(expr).lower():
                    rows: list[Any] = []
                    if entity is not None:
                        rows = self._bucket_for_model(entity)
                    else:
                        source_tables = list(statement.get_final_froms())
                        if source_tables:
                            rows = self._bucket_for_table(source_tables[0].name)
                    matched = [r for r in rows if _eval_sql_expr(whereclause, r)]
                    return _FakeResult(scalar_val=len(matched))

                if entity is not None:
                    rows = self._bucket_for_model(entity)
                    matched = [r for r in rows if _eval_sql_expr(whereclause, r)]

                    # Apply simple descending created_at sort if ORDER BY present
                    if getattr(statement, "_order_by_clauses", ()):
                        matched = sorted(
                            matched,
                            key=lambda r: (
                                getattr(
                                    r, "created_at", datetime.min.replace(tzinfo=UTC)
                                )
                                or datetime.min.replace(tzinfo=UTC)
                            ),
                            reverse=True,
                        )

                    offset_val = getattr(statement, "_offset", None) or 0
                    limit_val = getattr(statement, "_limit", None)
                    matched = matched[offset_val:]
                    if limit_val is not None:
                        matched = matched[:limit_val]
                    return _FakeResult(rows=matched)

        return _FakeResult(rows=[], scalar_val=0)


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
        return [
            self._store.zset_counts.get(key, 0) if op == "zcard" else 0
            for op, key in self._ops
        ]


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


def _build_seed_policy() -> PolicyModel:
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
        metadata_info={"seeded_by": "test_tenant_isolation"},
        created_by="system:seed",
        created_at=domain_policy.created_at,
        updated_at=domain_policy.updated_at,
    )


def _v1_assessment_payload(
    *, source_ip: str = "10.20.30.40", endpoint_id: str = "SRV-DB-ALPHA-01"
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
                "confidence": 0.92,
                "fidelity": 1.0,
                "rule_accuracy_hint": 95.0,
            },
            "context": {
                "rule_id": "RULE-ISO-001",
                "rule_name": "Suspicious LSASS Access",
                "source_ip": source_ip,
            },
        },
        "investigation_result": {
            "detection_event_id": event_id,
            "correlation_id": correlation_id,
            "telemetry": {
                "event_frequency": 12,
                "endpoints_touched": 3,
                "endpoint_class": EndpointClass.DATABASE_SERVER.value,
                "historical_incident_count": 2,
                "severity_hint": 80.0,
            },
            "touched_endpoints_detail": [
                {
                    "endpoint_id": endpoint_id,
                    "endpoint_class": EndpointClass.DATABASE_SERVER.value,
                    "is_compromised": True,
                }
            ],
            "evidence_summary": {
                "corroborated_events": 12,
                "source_artifact": "edr-memory-scan",
            },
        },
    }


@pytest.fixture
def isolated_db() -> _MultiTenantInMemoryAsyncSession:
    return _MultiTenantInMemoryAsyncSession(_build_seed_policy())


@pytest.fixture
def isolated_redis() -> _InMemoryAsyncRedis:
    return _InMemoryAsyncRedis()


@pytest_asyncio.fixture
async def tenant_client(
    isolated_db: _MultiTenantInMemoryAsyncSession,
    isolated_redis: _InMemoryAsyncRedis,
) -> AsyncGenerator[AsyncClient, None]:
    async def _override_db() -> AsyncGenerator[Any, None]:
        yield isolated_db

    async def _override_redis() -> AsyncGenerator[Any, None]:
        yield isolated_redis

    app.dependency_overrides[get_db_session] = _override_db
    app.dependency_overrides[get_redis_client] = _override_redis
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client
    app.dependency_overrides.pop(get_db_session, None)
    app.dependency_overrides.pop(get_redis_client, None)


class TestTenantIsolationAndRBAC:
    """Dedicated multi-tenant isolation & role separation verification suite."""

    async def test_missing_or_blank_tenant_id_rejected_with_401(
        self, tenant_client: AsyncClient
    ) -> None:
        """JWT tokens without a valid non-empty tenant_id must fail with HTTP 401."""
        missing_tid_token = _issue_jwt(
            sub="user-no-tid",
            tenant_id=None,
            roles=["ROLE_SECURITY_ADMIN"],
            scopes=["assessments:read"],
        )
        blank_tid_token = _issue_jwt(
            sub="user-blank-tid",
            tenant_id="   ",
            roles=["ROLE_SECURITY_ADMIN"],
            scopes=["assessments:read"],
        )

        r_missing = await tenant_client.get(
            "/v1/risk-assessments",
            headers={"Authorization": f"Bearer {missing_tid_token}"},
        )
        r_blank = await tenant_client.get(
            "/v1/risk-assessments",
            headers={"Authorization": f"Bearer {blank_tid_token}"},
        )

        assert r_missing.status_code == 401
        assert r_blank.status_code == 401

    async def test_cross_tenant_assessment_read_and_list_isolation(
        self,
        tenant_client: AsyncClient,
        isolated_db: _MultiTenantInMemoryAsyncSession,
    ) -> None:
        """
        Assessments created in tenant_alpha are completely invisible to tenant_beta
        (GET by ID returns 404 with zero leaked fields; GET list returns only own rows).
        """
        analyst_alpha = _issue_jwt(
            sub="analyst-alpha-1",
            tenant_id="tenant_alpha",
            roles=["ROLE_SOC_ANALYST_L1"],
            scopes=["assessments:read", "assessments:write"],
        )
        analyst_beta = _issue_jwt(
            sub="analyst-beta-1",
            tenant_id="tenant_beta",
            roles=["ROLE_SOC_ANALYST_L1"],
            scopes=["assessments:read", "assessments:write"],
        )

        create_alpha = await tenant_client.post(
            "/v1/risk-assessments",
            json=_v1_assessment_payload(
                source_ip="10.10.10.10", endpoint_id="SRV-ALPHA-01"
            ),
            headers={"Authorization": f"Bearer {analyst_alpha}"},
        )
        assert create_alpha.status_code == 201, create_alpha.text
        alpha_id = create_alpha.json()["assessment_id"]

        create_beta = await tenant_client.post(
            "/v1/risk-assessments",
            json=_v1_assessment_payload(
                source_ip="10.20.20.20", endpoint_id="SRV-BETA-01"
            ),
            headers={"Authorization": f"Bearer {analyst_beta}"},
        )
        assert create_beta.status_code == 201, create_beta.text
        beta_id = create_beta.json()["assessment_id"]

        # Verify persisted tenant bindings in DB rows
        by_id = {str(a.assessment_id): a for a in isolated_db.assessments}
        assert by_id[alpha_id].tenant_id == "tenant_alpha"
        assert by_id[beta_id].tenant_id == "tenant_beta"

        # Same-tenant read succeeds
        get_alpha_own = await tenant_client.get(
            f"/v1/risk-assessments/{alpha_id}",
            headers={"Authorization": f"Bearer {analyst_alpha}"},
        )
        assert get_alpha_own.status_code == 200
        assert get_alpha_own.json()["source_ip"] == "10.10.10.10"

        # Cross-tenant read MUST fail with 404 and leak zero resource fields
        get_beta_on_alpha = await tenant_client.get(
            f"/v1/risk-assessments/{alpha_id}",
            headers={"Authorization": f"Bearer {analyst_beta}"},
        )
        assert get_beta_on_alpha.status_code == 404
        body_text = get_beta_on_alpha.text
        assert "10.10.10.10" not in body_text
        assert "risk_score" not in body_text
        assert "applied_policy" not in body_text

        # List endpoints are strictly partitioned by tenant_id
        list_alpha = await tenant_client.get(
            "/v1/risk-assessments",
            headers={"Authorization": f"Bearer {analyst_alpha}"},
        )
        list_beta = await tenant_client.get(
            "/v1/risk-assessments",
            headers={"Authorization": f"Bearer {analyst_beta}"},
        )
        assert list_alpha.status_code == 200
        assert list_beta.status_code == 200
        alpha_ids = {item["assessment_id"] for item in list_alpha.json()}
        beta_ids = {item["assessment_id"] for item in list_beta.json()}
        assert alpha_ids == {alpha_id}
        assert beta_ids == {beta_id}

    async def test_cross_tenant_override_and_containment_denied_without_mutation(
        self,
        tenant_client: AsyncClient,
        isolated_db: _MultiTenantInMemoryAsyncSession,
    ) -> None:
        """
        A privileged ROLE_SECURITY_ADMIN in tenant_beta cannot override or trigger
        containment against an assessment owned by tenant_alpha (HTTP 404, 0 mutations).
        """
        analyst_alpha = _issue_jwt(
            sub="analyst-alpha-1",
            tenant_id="tenant_alpha",
            roles=["ROLE_SOC_ANALYST_L2"],
            scopes=["assessments:read", "assessments:write"],
        )
        admin_beta = _issue_jwt(
            sub="admin-beta-1",
            tenant_id="tenant_beta",
            roles=["ROLE_SECURITY_ADMIN"],
            scopes=[
                "assessments:read",
                "assessments:write",
                "assessments:override",
                "assessments:contain",
            ],
        )

        create_res = await tenant_client.post(
            "/v1/risk-assessments",
            json=_v1_assessment_payload(),
            headers={"Authorization": f"Bearer {analyst_alpha}"},
        )
        assert create_res.status_code == 201
        alpha_id = create_res.json()["assessment_id"]
        audit_count_before = len(isolated_db.audit_logs)

        override_res = await tenant_client.post(
            f"/v1/risk-assessments/{alpha_id}/override",
            json={
                "override_score": 15.0,
                "override_rating": RiskCategory.LOW.value,
                "justification": "Cross-tenant attacker attempting unauthorized override.",
                "ticket_reference": "INC-9999",
            },
            headers={"Authorization": f"Bearer {admin_beta}"},
        )
        assert override_res.status_code == 404

        contain_res = await tenant_client.post(
            f"/v1/risk-assessments/{alpha_id}/actions/contain",
            json={
                "action": "ISOLATE_HOST",
                "target_host": "srv-db-alpha-01.corp.local",
                "reason": "Cross-tenant containment abuse attempt.",
            },
            headers={"Authorization": f"Bearer {admin_beta}"},
        )
        assert contain_res.status_code == 404

        # Confirm target record and audit logs remain completely untouched
        target_row = next(
            a for a in isolated_db.assessments if str(a.assessment_id) == alpha_id
        )
        assert target_row.override_score is None
        assert target_row.overridden_by is None
        assert target_row.containment_status is None
        assert len(isolated_db.audit_logs) == audit_count_before

    async def test_intra_tenant_rbac_roles_enforced(
        self,
        tenant_client: AsyncClient,
        isolated_db: _MultiTenantInMemoryAsyncSession,
    ) -> None:
        """
        Within tenant_alpha, viewer / analyst / admin roles enforce strict
        least-privilege separation across reads, creation, overrides, and containment.
        """
        viewer_alpha = _issue_jwt(
            sub="viewer-alpha",
            tenant_id="tenant_alpha",
            roles=["ROLE_AUDITOR"],
            scopes=["assessments:read", "policies:read"],
        )
        analyst_alpha = _issue_jwt(
            sub="analyst-alpha",
            tenant_id="tenant_alpha",
            roles=["ROLE_SOC_ANALYST_L1"],
            scopes=["assessments:read", "assessments:write"],
        )
        admin_alpha = _issue_jwt(
            sub="admin-alpha",
            tenant_id="tenant_alpha",
            roles=["ROLE_SECURITY_ADMIN"],
            scopes=[
                "assessments:read",
                "assessments:write",
                "assessments:override",
                "assessments:contain",
                "policies:read",
                "policies:admin",
            ],
        )

        # Viewer cannot create assessments
        viewer_create = await tenant_client.post(
            "/v1/risk-assessments",
            json=_v1_assessment_payload(),
            headers={"Authorization": f"Bearer {viewer_alpha}"},
        )
        assert viewer_create.status_code == 403

        # Analyst CAN create assessments
        analyst_create = await tenant_client.post(
            "/v1/risk-assessments",
            json=_v1_assessment_payload(),
            headers={"Authorization": f"Bearer {analyst_alpha}"},
        )
        assert analyst_create.status_code == 201
        alpha_id = analyst_create.json()["assessment_id"]

        # Viewer CAN read same-tenant assessment
        viewer_get = await tenant_client.get(
            f"/v1/risk-assessments/{alpha_id}",
            headers={"Authorization": f"Bearer {viewer_alpha}"},
        )
        assert viewer_get.status_code == 200

        # Neither viewer nor L1 analyst can override or contain
        override_body = {
            "override_score": 25.0,
            "override_rating": RiskCategory.LOW.value,
            "justification": "Validated benign red-team exercise ticket.",
        }
        contain_body = {
            "action": "ISOLATE_HOST",
            "target_host": "srv-db-alpha-01.corp.local",
        }
        for unpriv_token in (viewer_alpha, analyst_alpha):
            r_ovr = await tenant_client.post(
                f"/v1/risk-assessments/{alpha_id}/override",
                json=override_body,
                headers={"Authorization": f"Bearer {unpriv_token}"},
            )
            r_con = await tenant_client.post(
                f"/v1/risk-assessments/{alpha_id}/actions/contain",
                json=contain_body,
                headers={"Authorization": f"Bearer {unpriv_token}"},
            )
            assert r_ovr.status_code == 403
            assert r_con.status_code == 403

        # Admin within tenant_alpha succeeds for both override and containment
        admin_ovr = await tenant_client.post(
            f"/v1/risk-assessments/{alpha_id}/override",
            json=override_body,
            headers={"Authorization": f"Bearer {admin_alpha}"},
        )
        assert admin_ovr.status_code == 200
        assert admin_ovr.json()["metadata"]["override"]["score"] == 25.0

        admin_con = await tenant_client.post(
            f"/v1/risk-assessments/{alpha_id}/actions/contain",
            json=contain_body,
            headers={"Authorization": f"Bearer {admin_alpha}"},
        )
        assert admin_con.status_code == 202
        con_json = admin_con.json()
        assert con_json["assessment_id"] == alpha_id
        assert con_json["tenant_id"] == "tenant_alpha"
        assert con_json["action_type"] == "ISOLATE_HOST"
        assert con_json["status"] == "QUEUED_FOR_CONTAINMENT"
        assert con_json["enforcement_executed"] is False
        assert con_json["execution_mode"] == "ASYNC_HANDOFF_ONLY"
        assert "queued" in con_json["message"].lower()

        target_row = next(
            a for a in isolated_db.assessments if str(a.assessment_id) == alpha_id
        )
        assert target_row.containment_status == "QUEUED_FOR_CONTAINMENT"
        assert target_row.containment_action_type == "ISOLATE_HOST"

        # Audit logs recorded under tenant_alpha
        actions = [log.action for log in isolated_db.audit_logs]
        assert "ANALYST_SCORE_OVERRIDE" in actions
        assert "CONTAINMENT_HANDOFF_QUEUED" in actions
        contain_audit = next(
            log
            for log in isolated_db.audit_logs
            if log.action == "CONTAINMENT_HANDOFF_QUEUED"
        )
        assert contain_audit.details["enforcement_executed"] is False
        assert contain_audit.details["execution_mode"] == "ASYNC_HANDOFF_ONLY"
        assert all(log.tenant_id == "tenant_alpha" for log in isolated_db.audit_logs)

    async def test_cross_tenant_policy_and_investigation_isolation(
        self,
        tenant_client: AsyncClient,
        isolated_db: _MultiTenantInMemoryAsyncSession,
    ) -> None:
        """
        Custom policies and investigations belong strictly to their creating tenant,
        while global baseline policies (tenant_id IS NULL) remain readable by both.
        """
        admin_alpha = _issue_jwt(
            sub="admin-alpha",
            tenant_id="tenant_alpha",
            roles=["ROLE_SECURITY_ADMIN"],
            scopes=[
                "policies:read",
                "policies:admin",
                "investigations:read",
                "investigations:write",
            ],
        )
        admin_beta = _issue_jwt(
            sub="admin-beta",
            tenant_id="tenant_beta",
            roles=["ROLE_SECURITY_ADMIN"],
            scopes=[
                "policies:read",
                "policies:admin",
                "investigations:read",
                "investigations:write",
            ],
        )

        # Create tenant-specific policy in tenant_alpha
        pol_res = await tenant_client.post(
            "/v1/policies",
            json={
                "name": "Alpha Strict Scoring Policy",
                "version": "alpha-policy-2026-09",
                "description": "Tenant Alpha custom policy",
                "is_active": False,
            },
            headers={"Authorization": f"Bearer {admin_alpha}"},
        )
        assert pol_res.status_code == 201, pol_res.text
        alpha_policy_id = pol_res.json()["policy_id"]

        # Beta can still read global baseline policy
        beta_global = await tenant_client.get(
            "/v1/policies/version/risk-policy-2026-01",
            headers={"Authorization": f"Bearer {admin_beta}"},
        )
        assert beta_global.status_code == 200

        # Beta CANNOT read, list, activate, or update Alpha's custom policy
        beta_get_ver = await tenant_client.get(
            "/v1/policies/version/alpha-policy-2026-09",
            headers={"Authorization": f"Bearer {admin_beta}"},
        )
        beta_get_id = await tenant_client.get(
            f"/v1/policies/{alpha_policy_id}",
            headers={"Authorization": f"Bearer {admin_beta}"},
        )
        beta_activate = await tenant_client.post(
            "/v1/policies/alpha-policy-2026-09/activate",
            headers={"Authorization": f"Bearer {admin_beta}"},
        )
        beta_list = await tenant_client.get(
            "/v1/policies?include_inactive=true",
            headers={"Authorization": f"Bearer {admin_beta}"},
        )
        assert beta_get_ver.status_code == 404
        assert beta_get_id.status_code == 404
        assert beta_activate.status_code == 404
        assert beta_list.status_code == 200
        assert all(p["version"] != "alpha-policy-2026-09" for p in beta_list.json())

        # Seed a tenant_alpha investigation row directly and confirm beta cannot read or list it
        inv_id = uuid4()
        corr_id = uuid4()
        det_id = uuid4()
        isolated_db.add(
            InvestigationModel(
                investigation_id=inv_id,
                tenant_id="tenant_alpha",
                correlation_id=corr_id,
                detection_event_id=det_id,
                event_frequency=7,
                endpoints_touched=2,
                dominant_endpoint_class=EndpointClass.DATABASE_SERVER,
                touched_endpoints_detail=[],
                historical_incident_count=1,
                telemetry_metadata={"source": "alpha-siem"},
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
            )
        )

        alpha_inv = await tenant_client.get(
            f"/v1/investigations/{inv_id}",
            headers={"Authorization": f"Bearer {admin_alpha}"},
        )
        beta_inv_id = await tenant_client.get(
            f"/v1/investigations/{inv_id}",
            headers={"Authorization": f"Bearer {admin_beta}"},
        )
        beta_inv_corr = await tenant_client.get(
            f"/v1/investigations/correlation/{corr_id}",
            headers={"Authorization": f"Bearer {admin_beta}"},
        )
        beta_inv_list = await tenant_client.get(
            "/v1/investigations",
            headers={"Authorization": f"Bearer {admin_beta}"},
        )
        alpha_inv_list = await tenant_client.get(
            "/v1/investigations",
            headers={"Authorization": f"Bearer {admin_alpha}"},
        )
        assert alpha_inv.status_code == 200, alpha_inv.text
        assert alpha_inv_list.status_code == 200
        assert [i["investigation_id"] for i in alpha_inv_list.json()] == [str(inv_id)]
        assert beta_inv_id.status_code == 404
        assert beta_inv_corr.status_code == 404
        assert beta_inv_list.status_code == 200
        assert beta_inv_list.json() == []
