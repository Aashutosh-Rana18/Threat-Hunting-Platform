from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.database.session import SessionLocal
from app.models.user import User
from app.security.tokens import decode_access_token
from app.websocket.manager import manager

router = APIRouter()


def _authenticate(token: str | None) -> User | None:
    """Decode and validate a WebSocket access token the same way get_current_user
    does for HTTP requests. Returns None if the token is missing/invalid/expired
    or the user no longer exists/is inactive."""
    if not token:
        return None
    payload = decode_access_token(token)
    if payload is None:
        return None
    # Reject partially-authenticated tokens (issued before MFA/email-OTP was
    # completed) -- same check get_current_user applies for HTTP requests.
    # Without this, the mfa_token/email_otp_token the client receives right
    # after password verification (but before the second factor) could be
    # used directly against this endpoint to get a live, authenticated event
    # stream, skipping the second factor entirely.
    if payload.get("mfa_pending") or payload.get("email_otp_pending"):
        return None
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.username == payload.get("sub")).first()
        if user is None or not user.is_active:
            return None
        if not user.is_approved:
            return None
        return user
    finally:
        db.close()


@router.websocket("/ws/{channel}")
async def websocket_endpoint(websocket: WebSocket, channel: str):
    token = None
    if channel not in {"events", "detections", "leads", "system-health"}:
        await websocket.close(code=4404)
        return

    from app.config import get_settings
    if get_settings().ENV.lower() == "production" and websocket.url.scheme != "wss":
        await websocket.close(code=4403)
        return
    origin = websocket.headers.get("origin")
    if origin and origin not in [o.strip() for o in get_settings().ALLOWED_ORIGINS.split(",")]:
        await websocket.close(code=4403)
        return
    protocols = websocket.scope.get("subprotocols", [])
    protocol = None
    if len(protocols) == 2 and protocols[0] == "thap":
        protocol, token = protocols
    user = _authenticate(token)
    if user is None:
        await websocket.close(code=4401)
        return

    await manager.connect(channel, websocket, user.organization_id, protocol)
    try:
        while True:
            await websocket.receive_text()  # keepalive / ignored client pings
    except WebSocketDisconnect:
        manager.disconnect(channel, websocket)
