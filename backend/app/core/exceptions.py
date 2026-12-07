import asyncio
import logging
import math
from typing import Any

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import RedisError
from redis.exceptions import TimeoutError as RedisTimeoutError
from sqlalchemy.exc import (
    DBAPIError,
    IntegrityError,
    InterfaceError,
    OperationalError,
)
from sqlalchemy.exc import TimeoutError as SQLAlchemyTimeoutError

logger = logging.getLogger(__name__)


def _sanitize_json_value(value: Any) -> Any:
    """Recursively convert non-finite floats (NaN, Inf, -Inf) to strings for JSONResponse."""
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, dict):
        return {k: _sanitize_json_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_json_value(item) for item in value]
    return value


class BaseAppException(Exception):
    def __init__(
        self,
        message: str,
        error_code: str = "INTERNAL_ERROR",
        status_code: int = 500,
        context: dict[str, Any] | None = None,
        retry_after: int | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.error_code = error_code
        self.status_code = status_code
        self.context = context or {}
        self.retry_after = retry_after

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "error_code": self.error_code,
            "message": self.message,
            "status_code": self.status_code,
        }
        if self.context:
            payload["context"] = self.context
        return payload


class InvariantViolationException(BaseAppException):
    def __init__(
        self,
        message: str,
        rule_name: str = "INVARIANT_VIOLATION",
        context: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message=message,
            error_code=f"INVARIANT_{rule_name}",
            status_code=422,
            context=context,
        )


class InsufficientEvidenceException(BaseAppException):
    """Raised when investigation evidence is missing, empty, or incomplete."""

    def __init__(
        self,
        message: str = "Insufficient investigation evidence to compute a risk score.",
        context: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message=message,
            error_code="INSUFFICIENT_EVIDENCE",
            status_code=422,
            context=context,
        )


class PolicyNotFoundException(BaseAppException):
    def __init__(
        self, policy_identifier: str, context: dict[str, Any] | None = None
    ) -> None:
        ctx = context or {}
        ctx["policy_identifier"] = policy_identifier
        super().__init__(
            message=f"Risk policy '{policy_identifier}' does not exist.",
            error_code="POLICY_NOT_FOUND",
            status_code=404,
            context=ctx,
        )


class AssessmentNotFoundException(BaseAppException):
    def __init__(
        self, assessment_id: str, context: dict[str, Any] | None = None
    ) -> None:
        ctx = context or {}
        ctx["assessment_id"] = assessment_id
        super().__init__(
            message=f"Risk assessment '{assessment_id}' could not be found.",
            error_code="ASSESSMENT_NOT_FOUND",
            status_code=404,
            context=ctx,
        )


class AuthenticationException(BaseAppException):
    def __init__(
        self,
        message: str = "Authentication required.",
        context: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message=message,
            error_code="AUTHENTICATION_FAILED",
            status_code=401,
            context=context,
        )


class AuthorizationException(BaseAppException):
    def __init__(
        self, required_scope: str | None = None, context: dict[str, Any] | None = None
    ) -> None:
        ctx = context or {}
        if required_scope:
            ctx["required_scope"] = required_scope
        super().__init__(
            message="Forbidden: Insufficient privileges.",
            error_code="INSUFFICIENT_PERMISSIONS",
            status_code=403,
            context=ctx,
        )


class IdempotencyConflictException(BaseAppException):
    """Raised when an Idempotency-Key conflicts on payload hash or in-flight lock timeout."""

    def __init__(
        self,
        idempotency_key: str,
        message: str = "Idempotency-Key was already used with a different request payload.",
        error_code: str = "IDEMPOTENCY_CONFLICT",
        status_code: int = 409,
        context: dict[str, Any] | None = None,
        retry_after: int | None = None,
    ) -> None:
        ctx = dict(context) if context else {}
        ctx.setdefault("idempotency_key", idempotency_key)
        super().__init__(
            message=message,
            error_code=error_code,
            status_code=status_code,
            context=ctx,
            retry_after=retry_after,
        )


class ServiceUnavailableException(BaseAppException):
    """Raised when a required backend dependency (PostgreSQL/Redis) is unreachable."""

    def __init__(
        self,
        message: str = "Required backend service is temporarily unavailable.",
        error_code: str = "SERVICE_UNAVAILABLE",
        context: dict[str, Any] | None = None,
        retry_after: int = 5,
    ) -> None:
        super().__init__(
            message=message,
            error_code=error_code,
            status_code=503,
            context=context,
            retry_after=retry_after,
        )


class GatewayTimeoutException(BaseAppException):
    """Raised when a required backend dependency (PostgreSQL/Redis) times out."""

    def __init__(
        self,
        message: str = "Backend dependency operation timed out.",
        error_code: str = "GATEWAY_TIMEOUT",
        context: dict[str, Any] | None = None,
        retry_after: int = 2,
    ) -> None:
        super().__init__(
            message=message,
            error_code=error_code,
            status_code=504,
            context=context,
            retry_after=retry_after,
        )


async def app_exception_handler(_: Request, exc: BaseAppException) -> JSONResponse:
    headers = (
        {"Retry-After": str(exc.retry_after)} if exc.retry_after is not None else None
    )
    return JSONResponse(
        status_code=exc.status_code,
        content=exc.to_dict(),
        headers=headers,
    )


async def value_error_handler(_: Request, exc: ValueError) -> JSONResponse:
    msg = str(exc)
    return JSONResponse(
        status_code=422,
        content={
            "error_code": "MODEL_VALIDATION_ERROR",
            "message": msg,
            "status_code": 422,
        },
    )


_EVIDENCE_FIELDS = {
    "investigation_result",
    "touched_endpoints_detail",
    "evidence_summary",
    "event_frequency",
    "endpoints_touched",
    "endpoint_class",
    "telemetry",
}


async def validation_exception_handler(
    _: Request, exc: RequestValidationError
) -> JSONResponse:
    encoded_errors = _sanitize_json_value(jsonable_encoder(exc.errors()))
    is_insufficient_evidence = any(
        isinstance(err, dict)
        and any(str(part) in _EVIDENCE_FIELDS for part in err.get("loc", ()))
        for err in encoded_errors
    )
    return JSONResponse(
        status_code=422,
        content={
            "error_code": (
                "INSUFFICIENT_EVIDENCE"
                if is_insufficient_evidence
                else "REQUEST_VALIDATION_ERROR"
            ),
            "message": (
                "Insufficient investigation evidence: required telemetry, "
                "touched endpoints, or evidence artifacts are missing or invalid."
                if is_insufficient_evidence
                else "Validation failed for request parameters or body."
            ),
            "status_code": 422,
            # jsonable_encoder + _sanitize_json_value handles non-serializable ctx
            # values and non-finite floats (NaN/Inf/-Inf).
            "context": {"errors": encoded_errors},
        },
    )


async def pydantic_validation_handler(_: Request, exc: ValidationError) -> JSONResponse:
    encoded_errors = _sanitize_json_value(jsonable_encoder(exc.errors()))
    return JSONResponse(
        status_code=422,
        content={
            "error_code": "MODEL_VALIDATION_ERROR",
            "message": "Data failed entity schema constraints.",
            "status_code": 422,
            "context": {"errors": encoded_errors},
        },
    )


async def redis_timeout_handler(_: Request, exc: RedisTimeoutError) -> JSONResponse:
    logger.warning("Redis command timed out: %s", exc)
    return JSONResponse(
        status_code=504,
        content={
            "error_code": "CACHE_TIMEOUT",
            "message": "Distributed cache operation timed out; retry shortly.",
            "status_code": 504,
        },
        headers={"Retry-After": "2"},
    )


async def redis_error_handler(_: Request, exc: RedisError) -> JSONResponse:
    logger.error("Redis infrastructure failure: %s", exc)
    return JSONResponse(
        status_code=503,
        content={
            "error_code": "CACHE_UNAVAILABLE",
            "message": "Distributed cache service is temporarily unavailable; retry shortly.",
            "status_code": 503,
        },
        headers={"Retry-After": "5"},
    )


async def database_timeout_handler(_: Request, exc: Exception) -> JSONResponse:
    logger.warning("Database or operation timed out: %s", exc)
    return JSONResponse(
        status_code=504,
        content={
            "error_code": "DATABASE_TIMEOUT",
            "message": "Database operation timed out; retry shortly.",
            "status_code": 504,
        },
        headers={"Retry-After": "2"},
    )


async def database_integrity_handler(_: Request, exc: IntegrityError) -> JSONResponse:
    logger.warning("Database integrity conflict: %s", exc)
    return JSONResponse(
        status_code=409,
        content={
            "error_code": "RESOURCE_CONFLICT",
            "message": "Request conflicts with an existing persisted resource.",
            "status_code": 409,
        },
    )


async def database_unavailable_handler(_: Request, exc: Exception) -> JSONResponse:
    logger.error("Database connection/operational failure: %s", exc)
    return JSONResponse(
        status_code=503,
        content={
            "error_code": "DATABASE_UNAVAILABLE",
            "message": "Database service is temporarily unavailable; retry shortly.",
            "status_code": 503,
        },
        headers={"Retry-After": "5"},
    )


async def unhandled_exception_handler(_: Request, exc: Exception) -> JSONResponse:
    logger.error("Unhandled exception at API boundary: %s", exc, exc_info=exc)
    return JSONResponse(
        status_code=500,
        content={
            "error_code": "INTERNAL_SERVER_ERROR",
            "message": "An unexpected server error occurred.",
            "status_code": 500,
        },
    )


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(BaseAppException, app_exception_handler)
    app.add_exception_handler(ValueError, value_error_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(ValidationError, pydantic_validation_handler)
    app.add_exception_handler(RedisTimeoutError, redis_timeout_handler)
    app.add_exception_handler(RedisConnectionError, redis_error_handler)
    app.add_exception_handler(RedisError, redis_error_handler)
    app.add_exception_handler(SQLAlchemyTimeoutError, database_timeout_handler)
    app.add_exception_handler(asyncio.TimeoutError, database_timeout_handler)
    app.add_exception_handler(TimeoutError, database_timeout_handler)
    app.add_exception_handler(IntegrityError, database_integrity_handler)
    app.add_exception_handler(OperationalError, database_unavailable_handler)
    app.add_exception_handler(InterfaceError, database_unavailable_handler)
    app.add_exception_handler(DBAPIError, database_unavailable_handler)
    app.add_exception_handler(ConnectionRefusedError, database_unavailable_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)
