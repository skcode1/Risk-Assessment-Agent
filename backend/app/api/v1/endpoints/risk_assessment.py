"""
Risk Assessment Primary API Endpoint Router.
Implements POST /api/v1/risk-assessments (deterministic scoring with distributed
Redis idempotency locks), GET /api/v1/risk-assessments (list),
GET /api/v1/risk-assessments/{assessment_id} (forensic retrieval),
analyst score override workflows, and host containment triggers with strict RBAC.
"""

import logging
from decimal import Decimal
from typing import Annotated

import redis.asyncio as aioredis
from fastapi import (
    APIRouter,
    Depends,
    Header,
    Path,
    Query,
    Response,
    status,
)
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.adapters import (
    V1AdapterValidationError,
    V1ContainmentActionRequest,
    V1ContainmentActionResponse,
    V1RiskAssessmentOverrideRequest,
    V1RiskAssessmentRequest,
    V1RiskAssessmentResponse,
    to_domain_detection,
    to_domain_investigation,
    to_v1_containment_response,
    to_v1_risk_response,
)
from app.api.v1.schemas import StrictExternalId, StrictUUID
from app.core.database import get_db_session
from app.core.exceptions import AssessmentNotFoundException
from app.core.idempotency import IdempotencyManager
from app.core.redis import get_redis_client
from app.core.security import TokenClaims, require_roles, require_scopes
from app.core.telemetry import get_tracer
from app.db.repositories import AssessmentRepository
from app.schemas.assessment import AssessmentDetailResponse
from app.services.risk_service import RiskOrchestrationService

logger = logging.getLogger(__name__)
router = APIRouter()
tracer = get_tracer()


@router.get(
    "",
    response_model=list[AssessmentDetailResponse],
    status_code=status.HTTP_200_OK,
    summary="List Risk Assessments",
)
async def list_risk_assessments(
    db: Annotated[AsyncSession, Depends(get_db_session)],
    claims: Annotated[TokenClaims, Depends(require_scopes("assessments:read"))],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[AssessmentDetailResponse]:
    """Lists recent risk assessments strictly scoped to the caller's tenant."""
    repo = AssessmentRepository(db)
    records = await repo.list_assessments(
        tenant_id=claims.tenant_id, limit=limit, offset=offset
    )
    return [AssessmentDetailResponse.from_record(r) for r in records]


@router.post(
    "",
    response_model=V1RiskAssessmentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Evaluate Cyber Risk Assessment",
)
async def evaluate_risk_assessment(
    request: V1RiskAssessmentRequest,
    response: Response,
    db: Annotated[AsyncSession, Depends(get_db_session)],
    redis: Annotated[aioredis.Redis, Depends(get_redis_client)],
    claims: Annotated[
        TokenClaims,
        Depends(require_scopes("assessments:write")),
        Depends(
            require_roles(
                "ROLE_SOC_ANALYST_L1",
                "ROLE_SOC_ANALYST_L2",
                "ROLE_SOC_LEAD",
                "ROLE_SECURITY_ADMIN",
            )
        ),
    ],
    idempotency_key: Annotated[
        StrictExternalId | None,
        Header(
            alias="Idempotency-Key",
            description="Unique token preventing duplicate evaluation of identical events",
        ),
    ] = None,
    policy_version: Annotated[
        StrictExternalId | None,
        Query(description="Specific immutable risk policy version to evaluate against"),
    ] = None,
) -> V1RiskAssessmentResponse | JSONResponse:
    """Executes deterministic scoring via explicit V1 schema adapters and Redis idempotency locking."""
    with tracer.start_as_current_span("endpoints.evaluate_risk_assessment") as span:
        span.set_attribute("actor_sub", claims.sub)
        span.set_attribute("tenant_id", claims.tenant_id)
        span.set_attribute(
            "correlation_id", str(request.detection_event.correlation_id)
        )

        try:
            detection_domain = to_domain_detection(
                request.detection_event,
                fallback_source_ip=request.source_ip,
            )
            if not detection_domain.context.source_ip:
                raise V1AdapterValidationError(
                    field="detection_event.context.source_ip",
                    invalid_value=None,
                    expected="non-empty IPv4 or IPv6 source_ip (on context.source_ip or top-level source_ip)",
                )
            expected_event_id = (
                detection_domain.event_id
                if request.detection_event.event_id is not None
                else None
            )
            investigation_domain = to_domain_investigation(
                request.investigation_result,
                expected_detection_event_id=expected_event_id,
                expected_correlation_id=detection_domain.correlation_id,
            )
        except V1AdapterValidationError as exc:
            return JSONResponse(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                content=exc.to_dict(),
            )

        async def _execute_assessment(
            *, commit_transaction: bool = True
        ) -> tuple[int, V1RiskAssessmentResponse]:
            risk_service = RiskOrchestrationService(
                db_session=db,
                redis_client=redis,
            )
            try:
                (
                    assessment_domain,
                    assessment_model,
                ) = await risk_service.assess_domain_risk(
                    detection=detection_domain,
                    investigation=investigation_domain,
                    tenant_id=claims.tenant_id,
                    policy_version=policy_version,
                    actor_identifier=claims.sub,
                )
                if commit_transaction:
                    await db.commit()
            except Exception:
                await db.rollback()
                raise
            v1_result = to_v1_risk_response(
                assessment_domain,
                policy_id=assessment_model.policy_id,
                created_at=assessment_model.created_at,
            )
            return status.HTTP_201_CREATED, v1_result

        if idempotency_key:
            span.set_attribute("idempotency_key", idempotency_key)
            idempotency_manager = IdempotencyManager(redis, db_session=db)
            try:
                outcome = await idempotency_manager.execute(
                    claims=claims,
                    idempotency_key=idempotency_key,
                    payload=request,
                    target_params={
                        "route": "POST:/v1/risk-assessments",
                        "policy_version": policy_version,
                    },
                    endpoint="POST:/v1/risk-assessments",
                    operation=lambda: _execute_assessment(commit_transaction=False),
                )
            except V1AdapterValidationError as exc:
                return JSONResponse(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    content=exc.to_dict(),
                )
            if outcome.replayed:
                response.status_code = status.HTTP_200_OK
                return V1RiskAssessmentResponse.model_validate(outcome.response_body)
            return outcome.response_body

        try:
            _, v1_result = await _execute_assessment(commit_transaction=True)
            return v1_result
        except V1AdapterValidationError as exc:
            return JSONResponse(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                content=exc.to_dict(),
            )


@router.get(
    "/{assessment_id}",
    response_model=AssessmentDetailResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve Risk Assessment by ID",
)
async def get_risk_assessment_by_id(
    assessment_id: Annotated[
        StrictUUID, Path(description="Primary UUID of the risk assessment record")
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    claims: Annotated[TokenClaims, Depends(require_scopes("assessments:read"))],
) -> AssessmentDetailResponse:
    """Retrieves full details of an evaluated risk assessment within the caller's tenant."""
    repo = AssessmentRepository(db)
    record = await repo.get_assessment(assessment_id, tenant_id=claims.tenant_id)

    if record is None:
        logger.warning(
            "Assessment lookup denied/not found: assessment_id=%s tenant_id=%s actor=%s",
            assessment_id,
            claims.tenant_id,
            claims.sub,
        )
        raise AssessmentNotFoundException(assessment_id=str(assessment_id))

    return AssessmentDetailResponse.from_record(record)


@router.post(
    "/{assessment_id}/override",
    response_model=AssessmentDetailResponse,
    status_code=status.HTTP_200_OK,
    summary="Manual Analyst Score Override",
)
async def override_risk_assessment(
    assessment_id: Annotated[
        StrictUUID, Path(description="Primary UUID of the risk assessment to override")
    ],
    request: V1RiskAssessmentOverrideRequest,
    db: Annotated[AsyncSession, Depends(get_db_session)],
    claims: Annotated[
        TokenClaims,
        Depends(require_scopes("assessments:override")),
        Depends(require_roles("ROLE_SOC_LEAD", "ROLE_SECURITY_ADMIN")),
    ],
) -> AssessmentDetailResponse:
    """Applies a human-in-the-loop analyst override strictly within the caller's tenant."""
    repo = AssessmentRepository(db)
    record = await repo.override_assessment(
        assessment_id,
        tenant_id=claims.tenant_id,
        override_score=Decimal(str(request.override_score)),
        override_rating=request.override_rating,
        justification=request.justification,
        actor=claims.preferred_username or claims.sub,
        ticket_reference=request.ticket_reference,
    )

    if record is None:
        logger.warning(
            "Override denied/not found: assessment_id=%s tenant_id=%s actor=%s",
            assessment_id,
            claims.tenant_id,
            claims.sub,
        )
        raise AssessmentNotFoundException(assessment_id=str(assessment_id))

    return AssessmentDetailResponse.from_record(record)


@router.post(
    "/{assessment_id}/actions/contain",
    response_model=V1ContainmentActionResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Queue Containment Handoff Request",
    description=(
        "Acknowledge and queue a containment handoff request (does not execute "
        "enforcement synchronously). Records queued handoff metadata and an immutable "
        "audit log entry for downstream SOAR/enforcement orchestration outside the V1 request lifecycle."
    ),
)
async def trigger_containment_action(
    assessment_id: Annotated[
        StrictUUID, Path(description="Primary UUID of the risk assessment")
    ],
    payload: V1ContainmentActionRequest,
    db: Annotated[AsyncSession, Depends(get_db_session)],
    claims: Annotated[
        TokenClaims,
        Depends(require_scopes("assessments:contain")),
        Depends(
            require_roles("ROLE_SOC_ANALYST_L2", "ROLE_SOC_LEAD", "ROLE_SECURITY_ADMIN")
        ),
    ],
) -> V1ContainmentActionResponse:
    """
    Acknowledge and record an asynchronous containment handoff strictly within
    the caller's tenant. Does not execute enforcement actions synchronously.
    """
    repo = AssessmentRepository(db)
    queued = await repo.queue_containment_handoff(
        assessment_id,
        tenant_id=claims.tenant_id,
        action=payload.action,
        actor=claims.sub,
        target_host=payload.target_host,
        reason=payload.reason,
        ticket_reference=payload.ticket_reference,
    )
    if queued is None:
        logger.warning(
            "Containment handoff denied/not found: assessment_id=%s tenant_id=%s actor=%s",
            assessment_id,
            claims.tenant_id,
            claims.sub,
        )
        raise AssessmentNotFoundException(assessment_id=str(assessment_id))

    return to_v1_containment_response(queued)
