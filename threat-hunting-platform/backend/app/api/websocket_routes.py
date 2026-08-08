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
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.username == payload.get("sub")).first()
        if user is None or not user.is_active:
            return None
        return user
    finally:
        db.close()


@router.websocket("/ws/{channel}")
async def websocket_endpoint(websocket: WebSocket, channel: str, token: str | None = None):
    if channel not in {"events", "detections", "leads", "system-health"}:
        await websocket.close(code=4404)
        return

    # Browsers can't set custom headers on `new WebSocket(...)`, so the token
    # is passed as a query param (?token=...) instead of an Authorization header.
    user = _authenticate(token)
    if user is None:
        await websocket.close(code=4401)
        return

    await manager.connect(channel, websocket, user.organization_id)
    try:
        while True:
            await websocket.receive_text()  # keepalive / ignored client pings
    except WebSocketDisconnect:
        manager.disconnect(channel, websocket)
