"""Zero-Trust principal authentication and role-based access control."""

from api.security.principal import (
    Principal,
    PrincipalAuthError,
    authenticate_principal,
    mint_signed_jwt,
    verify_signed_jwt,
)

__all__ = [
    "Principal",
    "PrincipalAuthError",
    "authenticate_principal",
    "mint_signed_jwt",
    "verify_signed_jwt",
]
