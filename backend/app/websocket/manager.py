import json
from fastapi import WebSocket


class ConnectionManager:
    def __init__(self):
        self.channels: dict[str, list[WebSocket]] = {
            "events": [], "detections": [], "leads": [], "system-health": [],
        }
        # Track which organization each connected socket belongs to, so
        # broadcast() can avoid leaking one tenant's telemetry to another.
        self.socket_org: dict[WebSocket, str] = {}

    async def connect(self, channel: str, websocket: WebSocket, organization_id: str, protocol=None):
        await websocket.accept(subprotocol=protocol)
        self.channels.setdefault(channel, []).append(websocket)
        self.socket_org[websocket] = organization_id

    def disconnect(self, channel: str, websocket: WebSocket):
        if websocket in self.channels.get(channel, []):
            self.channels[channel].remove(websocket)
        self.socket_org.pop(websocket, None)

    async def broadcast(self, channel: str, message: dict):
        # Messages tagged with an organization_id are only delivered to
        # sockets belonging to that same organization. Untagged messages
        # (e.g. system-wide health pings) go to everyone.
        message_org = message.get("organization_id")
        dead = []
        for ws in self.channels.get(channel, []):
            if message_org is not None and self.socket_org.get(ws) != message_org:
                continue
            try:
                await ws.send_text(json.dumps(message, default=str))
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(channel, ws)

    def client_count(self, channel: str) -> int:
        return len(self.channels.get(channel, []))


manager = ConnectionManager()
