from typing import ClassVar

from fastapi import status


class AppException(Exception):
    status_code: ClassVar[int] = status.HTTP_400_BAD_REQUEST
    error_code: ClassVar[str] = "APPLICATION_ERROR"
    detail: ClassVar[str] = "Application error."
    headers: ClassVar[dict[str, str] | None] = None

    def __init__(
        self,
        detail: str | None = None,
        *,
        error_code: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.detail = detail or self.__class__.detail
        self.error_code = error_code or self.__class__.error_code
        # Copy class-level headers so instances never share mutable dict state
        default_headers = self.__class__.headers
        merged_headers = dict(default_headers) if default_headers else {}
        if headers:
            merged_headers.update(headers)
        self.headers: dict[str, str] | None = merged_headers or None
        super().__init__(self.detail)


class BadRequestError(AppException):
    status_code = status.HTTP_400_BAD_REQUEST
    error_code = "BAD_REQUEST"
    detail = "Bad request."


class UnauthorizedError(AppException):
    status_code = status.HTTP_401_UNAUTHORIZED
    error_code = "UNAUTHORIZED"
    detail = "Authentication required."
    headers: ClassVar[dict[str, str] | None] = {"WWW-Authenticate": "Bearer"}


class ForbiddenError(AppException):
    status_code = status.HTTP_403_FORBIDDEN
    error_code = "FORBIDDEN"
    detail = "You do not have permission to perform this action."


class NotFoundError(AppException):
    status_code = status.HTTP_404_NOT_FOUND
    error_code = "NOT_FOUND"
    detail = "Resource not found."


class ConflictError(AppException):
    status_code = status.HTTP_409_CONFLICT
    error_code = "CONFLICT"
    detail = "Resource already exists or conflicts with current state."


class RateLimitError(AppException):
    status_code = status.HTTP_429_TOO_MANY_REQUESTS
    error_code = "RATE_LIMIT_EXCEEDED"
    detail = "Too many requests. Please try again later."

    def __init__(
        self,
        detail: str | None = None,
        *,
        retry_after: int | None = None,
        error_code: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        extra_headers = dict(headers) if headers else {}
        if retry_after is not None:
            extra_headers["Retry-After"] = str(retry_after)
        super().__init__(
            detail=detail,
            error_code=error_code,
            headers=extra_headers or None,
        )
