"""
KAIA Authority Context

Defines trusted authority contexts used by the permission system.
"""

from agents.permissions import (
    PERMISSION_CATALOG,
    KAIA_DELEGABLE_PERMISSIONS,
)


# Private token used to restrict context creation.
_AUTHORITY_TOKEN = object()


class AuthorityContext:
    """Represents an authority established by trusted application code."""

    def __init__(
        self,
        principal,
        grantable_permissions,
        token=None
    ):
        if token is not _AUTHORITY_TOKEN:
            raise PermissionError(
                "Authority contexts must be created by trusted code."
            )

        self._principal = principal
        self._grantable_permissions = frozenset(
            grantable_permissions
        )

    @property
    def principal(self):
        return self._principal

    @property
    def grantable_permissions(self):
        return self._grantable_permissions

    def can_manage_permissions(self):
        return self._principal in ("CEO", "KAIA")

    def can_delegate(self, permission):
        return permission in self._grantable_permissions


def create_ceo_authority():
    """Create the CEO authority context for trusted application use."""
    return AuthorityContext(
        "CEO",
        PERMISSION_CATALOG,
        _AUTHORITY_TOKEN
    )


def create_kaia_authority():
    """Create KAIA's restricted delegated authority context."""
    return AuthorityContext(
        "KAIA",
        KAIA_DELEGABLE_PERMISSIONS,
        _AUTHORITY_TOKEN
    )
