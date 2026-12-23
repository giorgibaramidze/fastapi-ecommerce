from fastapi import status

from app.core.exceptions import AppException, BadRequestError, NotFoundError


class UserNotFound(NotFoundError):
    error_code = "USER_NOT_FOUND"
    detail = "User not found."


class AddressNotFound(NotFoundError):
    error_code = "ADDRESS_NOT_FOUND"
    detail = "Shipping address not found."


class AddressLimitExceeded(BadRequestError):
    error_code = "ADDRESS_LIMIT_EXCEEDED"
    detail = "Maximum number of saved shipping addresses reached."


class InvalidAvatarFile(BadRequestError):
    error_code = "INVALID_AVATAR_FILE"
    detail = "Avatar must be a valid JPEG, PNG, or WebP image."


class AvatarTooLarge(AppException):
    status_code = status.HTTP_413_CONTENT_TOO_LARGE
    error_code = "AVATAR_TOO_LARGE"
    detail = "Avatar file exceeds the maximum allowed size."


class CannotModifySelf(BadRequestError):
    error_code = "CANNOT_MODIFY_SELF"
    detail = "Admins cannot ban or demote their own account."
