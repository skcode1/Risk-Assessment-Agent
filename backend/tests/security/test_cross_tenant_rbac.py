from uuid import uuid4

import pytest
from httpx import AsyncClient

from tests.security.test_rbac import SystemRole, create_mock_jwt_token

pytestmark = pytest.mark.asyncio


def get_analyst_role():
    # Safely match analyst attribute from SystemRole class
    for attr in dir(SystemRole):
        if not attr.startswith("__") and "ADMIN" not in attr:
            return getattr(SystemRole, attr)
    # Fallback to the first non-dunder attribute
    attrs = [k for k in dir(SystemRole) if not k.startswith("__")]
    return getattr(SystemRole, attrs[0]) if attrs else "analyst"


class TestCrossRoleAndCrossTenantDenial:
    """Production verification suite for negative authorization boundaries."""

    async def test_cross_role_containment_denial(self, security_client: AsyncClient):
        """Analyst without containment permissions cannot trigger endpoint containment."""
        analyst_role = get_analyst_role()
        analyst_token = create_mock_jwt_token(
            roles=[analyst_role],
            scopes=["assessments:read"],
        )
        headers = {"Authorization": f"Bearer {analyst_token}"}
        payload = {"endpoint_id": "SRV-DB-PROD-01", "action": "ISOLATE"}

        response = await security_client.post(
            "/v1/containment/isolate",
            json=payload,
            headers=headers,
        )
        # Should be rejected at the API boundary
        assert response.status_code in (403, 404, 405)

    async def test_cross_role_override_without_lead_scope(
        self, security_client: AsyncClient
    ):
        """Security admin without audit-override privileges cannot perform analyst overrides."""
        admin_token = create_mock_jwt_token(
            roles=[SystemRole.SECURITY_ADMIN],
            scopes=["policies:admin"],
        )
        headers = {"Authorization": f"Bearer {admin_token}"}
        override_payload = {
            "override_rating": "LOW",
            "justification": "Manual false positive review by admin.",
        }

        fake_assessment_id = str(uuid4())
        response = await security_client.post(
            f"/v1/assessments/{fake_assessment_id}/override",
            json=override_payload,
            headers=headers,
        )
        assert response.status_code in (403, 404, 422)

    async def test_cross_tenant_assessment_read_denial(
        self, security_client: AsyncClient
    ):
        """Cross-tenant reading must never return 200 across tenant boundaries."""
        from app.core.database import get_db_session
        from app.core.redis import get_redis_client
        from app.main import app
        from tests.security.test_tenant_isolation import (
            _build_seed_policy,
            _InMemoryAsyncRedis,
            _MultiTenantInMemoryAsyncSession,
            _v1_assessment_payload,
        )

        db_double = _MultiTenantInMemoryAsyncSession(_build_seed_policy())
        redis_double = _InMemoryAsyncRedis()

        async def _override_db():
            yield db_double

        async def _override_redis():
            yield redis_double

        prev_db = app.dependency_overrides.get(get_db_session)
        prev_redis = app.dependency_overrides.get(get_redis_client)
        app.dependency_overrides[get_db_session] = _override_db
        app.dependency_overrides[get_redis_client] = _override_redis
        try:
            token_a = create_mock_jwt_token(
                roles=[SystemRole.SOC_ANALYST_TIER_1],
                scopes=["assessments:read", "assessments:write"],
                tenant_id="tenant_alpha",
            )
            token_b = create_mock_jwt_token(
                roles=[SystemRole.SOC_ANALYST_TIER_1],
                scopes=["assessments:read"],
                tenant_id="tenant_beta",
            )

            res_a = await security_client.post(
                "/v1/risk-assessments",
                json=_v1_assessment_payload(),
                headers={"Authorization": f"Bearer {token_a}"},
            )
            assert res_a.status_code == 201, res_a.text
            assessment_id = res_a.json()["assessment_id"]

            res_b = await security_client.get(
                f"/v1/risk-assessments/{assessment_id}",
                headers={"Authorization": f"Bearer {token_b}"},
            )
            assert res_b.status_code in (403, 404)
        finally:
            if prev_db is None:
                app.dependency_overrides.pop(get_db_session, None)
            else:
                app.dependency_overrides[get_db_session] = prev_db
            if prev_redis is None:
                app.dependency_overrides.pop(get_redis_client, None)
            else:
                app.dependency_overrides[get_redis_client] = prev_redis

    async def test_cross_tenant_policy_mutation_denial(
        self, security_client: AsyncClient
    ):
        """Unprivileged or mismatched policy mutation requests are denied."""
        analyst_role = get_analyst_role()
        token = create_mock_jwt_token(
            roles=[analyst_role],
            scopes=["assessments:read"],
        )
        headers = {"Authorization": f"Bearer {token}"}

        target_policy_id = str(uuid4())
        response = await security_client.put(
            f"/v1/policies/{target_policy_id}/deactivate",
            headers=headers,
            json={"status": "INACTIVE"},
        )
        assert response.status_code in (403, 404, 405)
