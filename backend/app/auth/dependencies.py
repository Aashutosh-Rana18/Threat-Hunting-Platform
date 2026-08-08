import hmac

from fastapi import Depends, HTTPException, status, Header
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.user import User, Role, ROLE_PERMISSIONS
from app.security.tokens import decode_access_token
from app.config import get_settings
from app.services.organization_bootstrap import ensure_default_organization

settings = get_settings()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")


def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    payload = decode_access_token(token)
    if payload is None:
        raise credentials_exception
    # Reject partially-authenticated tokens (issued before MFA/email-OTP was
    # completed). These are only valid against their dedicated verify
    # endpoints and must never grant general API access.
    if payload.get("mfa_pending") or payload.get("email_otp_pending"):
        raise credentials_exception
    username = payload.get("sub")
    if username is None:
        raise credentials_exception
    user = db.query(User).filter(User.username == username).first()
    if user is None or not user.is_active:
        raise credentials_exception
    return user


def require_permission(permission: str):
    """FastAPI dependency factory enforcing RBAC via the permission matrix."""

    def _checker(current_user: User = Depends(get_current_user)) -> User:
        role = Role(current_user.role.value if hasattr(current_user.role, "value") else current_user.role)
        allowed = ROLE_PERMISSIONS.get(role, set())
        if permission not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{role.value}' lacks permission '{permission}'",
            )
        return current_user

    return _checker


def require_collector_or_user(permission: str):
    """
    Ingestion endpoints accept EITHER:
      - a valid X-Ingest-Key header (machine-to-machine, for telemetry agents — no
        human password ever stored on an endpoint), OR
      - a normal user JWT with the given permission (for manual/API testing use).
    If COLLECTOR_INGEST_KEY is unset, the key path is disabled entirely and only
    authenticated users can ingest.
    """

    def _checker(
        x_ingest_key: str | None = Header(default=None),
        token: str | None = Depends(OAuth2PasswordBearer(tokenUrl="/api/auth/login", auto_error=False)),
        db: Session = Depends(get_db),
    ):
        if settings.COLLECTOR_INGEST_KEY and x_ingest_key and hmac.compare_digest(x_ingest_key, settings.COLLECTOR_INGEST_KEY):
            # Shared legacy key -- until per-organization collector keys exist (Step 4),
            # telemetry from this key is attributed to the Default Organization.
            default_org = ensure_default_organization(db)
            return {"auth_type": "collector", "username": "collector-agent", "organization_id": default_org.id}

        if not token:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Provide a valid X-Ingest-Key or Bearer token")

        payload = decode_access_token(token)
        if payload is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token")
        if payload.get("mfa_pending") or payload.get("email_otp_pending"):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token")
        user = db.query(User).filter(User.username == payload.get("sub")).first()
        if user is None or not user.is_active:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid credentials")
        role = Role(user.role.value if hasattr(user.role, "value") else user.role)
        if permission not in ROLE_PERMISSIONS.get(role, set()):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Role '{role.value}' lacks permission '{permission}'")
        return {"auth_type": "user", "username": user.username, "organization_id": user.organization_id}

    return _checker
