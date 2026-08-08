"""
The worker runs as a separate process from the FastAPI app, so it can't call the
in-process ConnectionManager directly. Instead the worker PUBLISHes to Redis pub/sub
channels, and FastAPI subscribes on startup and rebroadcasts to WebSocket clients.
"""
import json

import redis
import redis.asyncio as aioredis

from app.config import get_settings
from app.websocket.manager import manager

settings = get_settings()

PUBSUB_CHANNELS = ["thap:pubsub:events", "thap:pubsub:detections", "thap:pubsub:leads", "thap:pubsub:system-health"]
CHANNEL_TO_WS = {
    "thap:pubsub:events": "events",
    "thap:pubsub:detections": "detections",
    "thap:pubsub:leads": "leads",
    "thap:pubsub:system-health": "system-health",
}


def publish_update(channel: str, payload: dict) -> None:
    """Synchronous publisher used by the worker process."""
    client = redis.Redis.from_url(settings.REDIS_URL, decode_responses=True)
    client.publish(channel, json.dumps(payload, default=str))


async def run_pubsub_listener():
    """Background task started by FastAPI on startup."""
    client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
    pubsub = client.pubsub()
    await pubsub.subscribe(*PUBSUB_CHANNELS)
    async for message in pubsub.listen():
        if message["type"] != "message":
            continue
        ws_channel = CHANNEL_TO_WS.get(message["channel"])
        if not ws_channel:
            continue
        try:
            data = json.loads(message["data"])
        except json.JSONDecodeError:
            continue
        await manager.broadcast(ws_channel, data)
