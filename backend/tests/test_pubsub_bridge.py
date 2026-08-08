import json
from unittest.mock import MagicMock, patch

from app.websocket.pubsub_bridge import publish_update, PUBSUB_CHANNELS, CHANNEL_TO_WS


def test_all_pubsub_channels_have_a_websocket_mapping():
    for channel in PUBSUB_CHANNELS:
        assert channel in CHANNEL_TO_WS


def test_channel_to_ws_values_are_valid_ws_channel_names():
    valid = {"events", "detections", "leads", "system-health"}
    for ws_channel in CHANNEL_TO_WS.values():
        assert ws_channel in valid


def test_publish_update_serializes_payload_with_datetime_safety():
    from datetime import datetime, timezone

    with patch("app.websocket.pubsub_bridge.redis.Redis") as mock_redis_cls:
        mock_client = MagicMock()
        mock_redis_cls.from_url.return_value = mock_client

        payload = {"id": "abc123", "time": datetime.now(timezone.utc), "score": 91.5}
        publish_update("thap:pubsub:events", payload)

        assert mock_client.publish.called
        channel_arg, message_arg = mock_client.publish.call_args[0]
        assert channel_arg == "thap:pubsub:events"
        # must be valid JSON (datetime should have been coerced to string via default=str)
        decoded = json.loads(message_arg)
        assert decoded["id"] == "abc123"
        assert decoded["score"] == 91.5


def test_publish_update_handles_nested_dict_payload():
    with patch("app.websocket.pubsub_bridge.redis.Redis") as mock_redis_cls:
        mock_client = MagicMock()
        mock_redis_cls.from_url.return_value = mock_client

        publish_update("thap:pubsub:leads", {"lead": {"id": "x", "score": 50}})
        channel_arg, message_arg = mock_client.publish.call_args[0]
        decoded = json.loads(message_arg)
        assert decoded["lead"]["id"] == "x"
