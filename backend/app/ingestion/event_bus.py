"""
Event bus abstraction over Redis Streams.

Designed so the underlying transport (Redis Streams today, Kafka later)
can be swapped without touching producer/consumer call sites.
"""
import json
from abc import ABC, abstractmethod
from typing import Any

import redis

from app.config import get_settings

settings = get_settings()


class EventBus(ABC):
    @abstractmethod
    def publish(self, stream: str, payload: dict[str, Any]) -> str:
        ...

    @abstractmethod
    def ensure_consumer_group(self, stream: str, group: str) -> None:
        ...

    @abstractmethod
    def read_group(self, stream: str, group: str, consumer: str, count: int = 10, block_ms: int = 5000):
        ...

    @abstractmethod
    def ack(self, stream: str, group: str, message_id: str) -> None:
        ...


class RedisStreamsEventBus(EventBus):
    def __init__(self, redis_url: str | None = None):
        self.client = redis.Redis.from_url(redis_url or settings.REDIS_URL, decode_responses=True)

    def publish_many(self, stream, payloads):
        with self.client.pipeline(transaction=False) as pipeline:
            for payload in payloads:
                pipeline.xadd(stream, {"data": json.dumps(payload, default=str)})
            return pipeline.execute()

    def publish(self, stream: str, payload: dict[str, Any]) -> str:
        return self.client.xadd(stream, {"data": json.dumps(payload, default=str)})

    def ensure_consumer_group(self, stream: str, group: str) -> None:
        try:
            self.client.xgroup_create(name=stream, groupname=group, id="0", mkstream=True)
        except redis.exceptions.ResponseError as e:
            if "BUSYGROUP" not in str(e):
                raise

    def read_group(self, stream: str, group: str, consumer: str, count: int = 10, block_ms: int = 5000):
        results = self.client.xreadgroup(
            groupname=group, consumername=consumer,
            streams={stream: ">"}, count=count, block=block_ms,
        )
        parsed = []
        for _stream_name, messages in results or []:
            for message_id, fields in messages:
                try:
                    data = json.loads(fields.get("data", "{}"))
                except json.JSONDecodeError:
                    data = {}
                parsed.append((message_id, data))
        return parsed

    def ack(self, stream: str, group: str, message_id: str) -> None:
        self.client.xack(stream, group, message_id)

    def recover(self, stream, group, consumer, cursor):
        next_cursor, rows, *_ = self.client.xautoclaim(stream, group, consumer, 30000, cursor, count=32)
        recovered = []
        for mid, fields in rows:
            try:
                payload = json.loads(fields.get("data", "{}"))
            except ValueError:
                payload = {}
            recovered.append((mid, payload if isinstance(payload, dict) else {}))
        return next_cursor, recovered

    def pending_count(self, stream: str, group: str) -> int:
        try:
            info = self.client.xpending(stream, group)
            return info.get("pending", 0) if isinstance(info, dict) else 0
        except redis.exceptions.RedisError:
            return 0

    def stream_length(self, stream: str) -> int:
        try:
            return self.client.xlen(stream)
        except redis.exceptions.RedisError:
            return 0

    def ping(self) -> bool:
        try:
            return bool(self.client.ping())
        except redis.exceptions.RedisError:
            return False


_bus_singleton: RedisStreamsEventBus | None = None


def get_event_bus() -> RedisStreamsEventBus:
    global _bus_singleton
    if _bus_singleton is None:
        _bus_singleton = RedisStreamsEventBus()
    return _bus_singleton
