from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.user import User, Role
from app.models.security import EmailOTP
from app.models.organization import Organization
from app.security.passwords import hash_password, verify_password
from app.security.tokens import create_access_token, decode_access_token, create_mfa_pending_token, create_email_otp_pending_token
from app.security.otp import generate_otp, hash_otp, otp_expiry, MAX_ATTEMPTS
from app.security.rate_limit import limiter
from app.security.audit import log_action
from app.notifications.email import send_otp_email
from app.auth.dependencies import get_current_user, require_permission
from app.services.organization_bootstrap import ensure_default_organization
import pyotp

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _is_expired(expires_at: datetime) -> bool:
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at < datetime.now(timezone.utc)


class TokenResponse(BaseModel):
    access_token: str | None = None
    token_type: str = "bearer"
    role: str | None = None
    username: str | None = None
    mfa_required: bool = False
    mfa_token: str | None = None
    email_otp_required: bool = False
    email_otp_token: str | None = None


class UserCreateRequest(BaseModel):
    username: str
    email: str
    password: str = Field(min_length=8)
    role: Role = Role.VIEWER


class UserOut(BaseModel):
    id: str
    username: str
    email: str
    role: str
    is_active: bool
    is_approved: bool = True
    mfa_enabled: bool = False
    organization_id: str | None = None
    organization_name: str | None = None

    class Config:
        from_attributes = True


def _user_out(user: User, db: Session) -> UserOut:
    org_name = None
    if user.organization_id:
        org = db.query(Organization).filter(Organization.id == user.organization_id).first()
        org_name = org.name if org else None
    return UserOut(
        id=user.id, username=user.username, email=user.email, role=user.role.value if hasattr(user.role, "value") else user.role,
        is_active=user.is_active, is_approved=user.is_approved, mfa_enabled=user.mfa_enabled,
        organization_id=user.organization_id, organization_name=org_name,
    )


def _issue_token_response(user: User) -> TokenResponse:
    role_value = user.role.value if hasattr(user.role, "value") else user.role
    token = create_access_token(subject=user.username, role=role_value, organization_id=user.organization_id)
    return TokenResponse(access_token=token, role=role_value, username=user.username)


def _get_or_create_organization(db: Session, name: str) -> Organization:
    name = name.strip()
    org = db.query(Organization).filter(Organization.name == name).first()
    if org:
        return org
    org = Organization(name=name)
    db.add(org)
    db.commit()
    db.refresh(org)
    return org


# --- Login (password -> TOTP if enabled, else email OTP by default) ------------------

@router.post("/login", response_model=TokenResponse)
@limiter.limit("5/minute")
def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == form_data.username).first()
    if not user or not verify_password(form_data.password, user.hashed_password):
        log_action(db, form_data.username, "LOGIN_FAILED", details={"reason": "invalid_credentials"})
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    if not user.is_active:
        log_action(db, user.username, "LOGIN_FAILED", details={"reason": "account_disabled"})
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account disabled")

    if user.mfa_enabled:
        mfa_token = create_mfa_pending_token(user.username)
        log_action(db, user.username, "LOGIN_MFA_REQUIRED")
        return TokenResponse(mfa_required=True, mfa_token=mfa_token)

    code = generate_otp()
    db.add(EmailOTP(email=user.email, code_hash=hash_otp(code), purpose="LOGIN", expires_at=otp_expiry()))
    db.commit()
    send_result = send_otp_email(user.email, code, "LOGIN")
    email_otp_token = create_email_otp_pending_token(user.username, "LOGIN")
    log_action(db, user.username, "LOGIN_EMAIL_OTP_SENT", details={"email_status": send_result["status"]})
    return TokenResponse(email_otp_required=True, email_otp_token=email_otp_token)


class EmailOtpVerifyRequest(BaseModel):
    email_otp_token: str
    code: str


@router.post("/otp/verify-login", response_model=TokenResponse)
@limiter.limit("5/minute")
def verify_login_otp(request: Request, payload: EmailOtpVerifyRequest, db: Session = Depends(get_db)):
    token_payload = decode_access_token(payload.email_otp_token)
    if not token_payload or not token_payload.get("email_otp_pending") or token_payload.get("purpose") != "LOGIN":
        raise HTTPException(401, "Invalid or expired session, please log in again")
    user = db.query(User).filter(User.username == token_payload["sub"]).first()
    if not user:
        raise HTTPException(401, "Invalid session")

    otp_row = (
        db.query(EmailOTP)
        .filter(EmailOTP.email == user.email, EmailOTP.purpose == "LOGIN", EmailOTP.used == False)  # noqa: E712
        .order_by(EmailOTP.created_at.desc())
        .first()
    )
    if not otp_row or _is_expired(otp_row.expires_at):
        raise HTTPException(401, "Code expired, please log in again")
    if otp_row.attempts >= MAX_ATTEMPTS:
        raise HTTPException(429, "Too many attempts, please log in again")
    if hash_otp(payload.code) != otp_row.code_hash:
        otp_row.attempts += 1
        db.commit()
        log_action(db, user.username, "LOGIN_OTP_FAILED")
        raise HTTPException(401, "Invalid code")

    otp_row.used = True
    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    log_action(db, user.username, "LOGIN_SUCCESS_EMAIL_OTP")
    return _issue_token_response(user)


# --- Signup (email OTP verification, organization join-or-create) -------------------

class SignupRequest(BaseModel):
    username: str
    email: str
    password: str = Field(min_length=8)
    organization_name: str


class SignupResponse(BaseModel):
    signup_token: str
    email_status: str


@router.post("/signup", response_model=SignupResponse)
@limiter.limit("3/minute")
def signup(request: Request, payload: SignupRequest, db: Session = Depends(get_db)):
    if not payload.organization_name.strip():
        raise HTTPException(400, "Organization/company name is required")
    if db.query(User).filter(User.username == payload.username).first():
        raise HTTPException(400, "Username already taken")
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(400, "Email already registered")

    code = generate_otp()
    db.add(EmailOTP(
        email=payload.email, code_hash=hash_otp(code), purpose="SIGNUP",
        payload={
            "username": payload.username, "email": payload.email,
            "hashed_password": hash_password(payload.password),
            "organization_name": payload.organization_name.strip(),
        },
        expires_at=otp_expiry(),
    ))
    db.commit()
    send_result = send_otp_email(payload.email, code, "SIGNUP")
    signup_token = create_email_otp_pending_token(payload.email, "SIGNUP")
    return SignupResponse(signup_token=signup_token, email_status=send_result["status"])


class SignupVerifyRequest(BaseModel):
    signup_token: str
    code: str


@router.post("/signup/verify", response_model=TokenResponse)
@limiter.limit("5/minute")
def signup_verify(request: Request, payload: SignupVerifyRequest, db: Session = Depends(get_db)):
    token_payload = decode_access_token(payload.signup_token)
    if not token_payload or not token_payload.get("email_otp_pending") or token_payload.get("purpose") != "SIGNUP":
        raise HTTPException(401, "Invalid or expired signup session, please sign up again")
    email = token_payload["sub"]

    otp_row = (
        db.query(EmailOTP)
        .filter(EmailOTP.email == email, EmailOTP.purpose == "SIGNUP", EmailOTP.used == False)  # noqa: E712
        .order_by(EmailOTP.created_at.desc())
        .first()
    )
    if not otp_row or _is_expired(otp_row.expires_at):
        raise HTTPException(401, "Code expired, please sign up again")
    if otp_row.attempts >= MAX_ATTEMPTS:
        raise HTTPException(429, "Too many attempts, please sign up again")
    if hash_otp(payload.code) != otp_row.code_hash:
        otp_row.attempts += 1
        db.commit()
        raise HTTPException(401, "Invalid code")

    if db.query(User).filter(User.email == email).first():
        raise HTTPException(400, "Email already registered")
    if db.query(User).filter(User.username == otp_row.payload["username"]).first():
        raise HTTPException(400, "Username already taken, please sign up again with a different username")

    pending = otp_row.payload
    org = _get_or_create_organization(db, pending["organization_name"])

    # First user to ever join a brand-new organization becomes its ADMIN and is
    # approved immediately (there's no one else to approve them). Everyone who
    # signs up claiming an *existing* organization's name afterward starts as
    # an UNAPPROVED VIEWER -- they can log in, but have no permissions (see
    # require_permission / get_current_user) until an admin of that
    # organization explicitly approves them. This prevents anyone who simply
    # knows or guesses a company's name from self-enrolling into that
    # company's live dashboard.
    existing_members = db.query(User).filter(User.organization_id == org.id).count()
    is_new_org = existing_members == 0
    role = Role.ADMIN if is_new_org else Role.VIEWER

    user = User(
        username=pending["username"], email=pending["email"], hashed_password=pending["hashed_password"],
        role=role, organization_id=org.id, is_approved=is_new_org,
    )
    db.add(user)
    otp_row.used = True
    db.commit()
    db.refresh(user)

    log_action(db, user.username, "SIGNUP_SUCCESS", details={"organization": org.name, "role": role.value})
    return _issue_token_response(user)


# --- Forgot / Reset password (email OTP) --------------------------------------------

class ForgotPasswordRequest(BaseModel):
    identifier: str  # username OR email


class ForgotPasswordResponse(BaseModel):
    message: str
    reset_token: str


@router.post("/forgot-password", response_model=ForgotPasswordResponse)
@limiter.limit("3/minute")
def forgot_password(request: Request, payload: ForgotPasswordRequest, db: Session = Depends(get_db)):
    identifier = payload.identifier.strip()
    user = db.query(User).filter((User.email == identifier) | (User.username == identifier)).first()
    # Always use the account's real email for the OTP token/send, whether the
    # person looked themselves up by username or email -- never leak which one
    # matched via the response, which stays identical either way.
    lookup_email = user.email if user else identifier
    reset_token = create_email_otp_pending_token(lookup_email, "PASSWORD_RESET")
    if user:
        code = generate_otp()
        db.add(EmailOTP(email=user.email, code_hash=hash_otp(code), purpose="PASSWORD_RESET", expires_at=otp_expiry()))
        db.commit()
        send_otp_email(user.email, code, "PASSWORD_RESET")
        log_action(db, user.username, "PASSWORD_RESET_REQUESTED")
    return ForgotPasswordResponse(message="If that account exists, a reset code has been sent to its email.", reset_token=reset_token)


class ResetPasswordRequest(BaseModel):
    reset_token: str
    code: str
    new_password: str = Field(min_length=8)


@router.post("/reset-password")
@limiter.limit("5/minute")
def reset_password(request: Request, payload: ResetPasswordRequest, db: Session = Depends(get_db)):
    token_payload = decode_access_token(payload.reset_token)
    if not token_payload or not token_payload.get("email_otp_pending") or token_payload.get("purpose") != "PASSWORD_RESET":
        raise HTTPException(401, "Invalid or expired reset session")
    email = token_payload["sub"]

    otp_row = (
        db.query(EmailOTP)
        .filter(EmailOTP.email == email, EmailOTP.purpose == "PASSWORD_RESET", EmailOTP.used == False)  # noqa: E712
        .order_by(EmailOTP.created_at.desc())
        .first()
    )
    if not otp_row or _is_expired(otp_row.expires_at):
        raise HTTPException(401, "Code expired, please request a new reset code")
    if otp_row.attempts >= MAX_ATTEMPTS:
        raise HTTPException(429, "Too many attempts, please request a new reset code")
    if hash_otp(payload.code) != otp_row.code_hash:
        otp_row.attempts += 1
        db.commit()
        raise HTTPException(401, "Invalid code")

    user = db.query(User).filter(User.email == email).first()
    if not user:
        raise HTTPException(400, "Account no longer exists")

    user.hashed_password = hash_password(payload.new_password)
    otp_row.used = True
    db.commit()
    log_action(db, user.username, "PASSWORD_RESET_SUCCESS")
    return {"success": True}


# --- Admin user management -----------------------------------------------------------

@router.get("/users", response_model=list[UserOut])
def list_users(
    db: Session = Depends(get_db),
    admin: User = Depends(require_permission("manage_users")),
):
    users = db.query(User).filter(User.organization_id == admin.organization_id).order_by(User.username).all()
    return [_user_out(u, db) for u in users]


@router.post("/users/{user_id}/approve", response_model=UserOut)
def approve_user(
    user_id: str,
    db: Session = Depends(get_db),
    admin: User = Depends(require_permission("manage_users")),
):
    """Approve a user who self-enrolled into this organization via signup and
    is currently pending (see signup_verify). Scoped to the admin's own
    organization -- an admin can only approve members of their own org."""
    user = db.query(User).filter(User.id == user_id, User.organization_id == admin.organization_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found in your organization")
    user.is_approved = True
    db.commit()
    db.refresh(user)
    log_action(db, admin.username, "USER_APPROVED", details={"approved_user": user.username})
    return _user_out(user, db)


@router.post("/register", response_model=UserOut, status_code=201)
def register_user(
    payload: UserCreateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_permission("manage_users")),
):
    if db.query(User).filter(User.username == payload.username).first():
        raise HTTPException(status_code=400, detail="Username already exists")
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status_code=400, detail="Email already registered")
    user = User(
        username=payload.username,
        email=payload.email,
        hashed_password=hash_password(payload.password),
        role=payload.role,
        organization_id=admin.organization_id,  # new users join the admin's own organization
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return _user_out(user, db)


@router.get("/me", response_model=UserOut)
def read_me(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return _user_out(current_user, db)


@router.post("/bootstrap-admin", response_model=UserOut, status_code=201)
def bootstrap_admin(payload: UserCreateRequest, db: Session = Depends(get_db)):
    """One-time bootstrap route -- only works if NO users exist yet. Prevents lockout on fresh installs."""
    if db.query(User).count() > 0:
        raise HTTPException(status_code=403, detail="Bootstrap already completed; use /register as an admin")
    org = ensure_default_organization(db)
    user = User(
        username=payload.username,
        email=payload.email,
        hashed_password=hash_password(payload.password),
        role=Role.ADMIN,
        organization_id=org.id,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return _user_out(user, db)


# --- MFA (TOTP, optional stronger 2nd factor) -----------------------------------------

class MFASetupResponse(BaseModel):
    secret: str
    provisioning_uri: str


@router.post("/mfa/setup", response_model=MFASetupResponse)
def mfa_setup(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if current_user.mfa_enabled:
        raise HTTPException(409, "Disable the existing authenticator with your password before enrolling again")
    secret = pyotp.random_base32()
    current_user.mfa_secret = secret
    current_user.mfa_enabled = False
    db.commit()
    uri = pyotp.totp.TOTP(secret).provisioning_uri(name=current_user.username, issuer_name="THAP SentinelHunt")
    return MFASetupResponse(secret=secret, provisioning_uri=uri)


class MFACodeRequest(BaseModel):
    code: str


@router.post("/mfa/enable")
def mfa_enable(payload: MFACodeRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not current_user.mfa_secret:
        raise HTTPException(400, "Call /mfa/setup first")
    totp = pyotp.TOTP(current_user.mfa_secret)
    if not totp.verify(payload.code, valid_window=1):
        raise HTTPException(400, "Invalid MFA code")
    current_user.mfa_enabled = True
    db.commit()
    log_action(db, current_user.username, "MFA_ENABLED")
    return {"mfa_enabled": True}


class MFADisableRequest(BaseModel):
    password: str


@router.post("/mfa/disable")
def mfa_disable(payload: MFADisableRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    # Disabling a second factor is security-sensitive: requiring the current
    # password (not just a valid session token) means a hijacked/stolen
    # session alone isn't enough to silently strip 2FA off an account to make
    # a later takeover easier.
    if not verify_password(payload.password, current_user.hashed_password):
        log_action(db, current_user.username, "MFA_DISABLE_FAILED", details={"reason": "invalid_password"})
        raise HTTPException(401, "Incorrect password")
    current_user.mfa_enabled = False
    current_user.mfa_secret = None
    db.commit()
    log_action(db, current_user.username, "MFA_DISABLED")
    return {"mfa_enabled": False}


class MFALoginVerifyRequest(BaseModel):
    mfa_token: str
    code: str


@router.post("/mfa/verify-login", response_model=TokenResponse)
@limiter.limit("5/minute")
def mfa_verify_login(request: Request, payload: MFALoginVerifyRequest, db: Session = Depends(get_db)):
    token_payload = decode_access_token(payload.mfa_token)
    if not token_payload or not token_payload.get("mfa_pending"):
        raise HTTPException(401, "Invalid or expired MFA session")
    user = db.query(User).filter(User.username == token_payload["sub"]).first()
    if not user or not user.mfa_enabled or not user.mfa_secret:
        raise HTTPException(401, "MFA not configured for this account")
    totp = pyotp.TOTP(user.mfa_secret)
    if not totp.verify(payload.code, valid_window=1):
        log_action(db, user.username, "MFA_VERIFY_FAILED")
        raise HTTPException(401, "Invalid MFA code")
    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    log_action(db, user.username, "LOGIN_SUCCESS_MFA")
    return _issue_token_response(user)