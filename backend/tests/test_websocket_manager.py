import pytest
from unittest.mock import AsyncMock

from app.websocket.manager import ConnectionManager


@pytest.mark.asyncio
async def test_connect_adds_websocket_to_channel():
    manager = ConnectionManager()
    ws = AsyncMock()
    await manager.connect("events", ws, "org-a")
    assert manager.client_count("events") == 1
    ws.accept.assert_awaited_once()


def test_disconnect_removes_websocket():
    manager = ConnectionManager()
    ws = AsyncMock()
    manager.channels["events"].append(ws)
    manager.disconnect("events", ws)
    assert manager.client_count("events") == 0


def test_disconnect_nonexistent_websocket_is_safe():
    manager = ConnectionManager()
    ws = AsyncMock()
    manager.disconnect("events", ws)  # should not raise
    assert manager.client_count("events") == 0


@pytest.mark.asyncio
async def test_broadcast_sends_to_all_clients_in_channel():
    manager = ConnectionManager()
    ws1, ws2 = AsyncMock(), AsyncMock()
    manager.channels["leads"] = [ws1, ws2]

    await manager.broadcast("leads", {"id": "lead-1", "score": 90})

    ws1.send_text.assert_awaited_once()
    ws2.send_text.assert_awaited_once()


@pytest.mark.asyncio
async def test_broadcast_removes_dead_connections():
    manager = ConnectionManager()
    dead_ws = AsyncMock()
    dead_ws.send_text.side_effect = Exception("connection closed")
    manager.channels["events"] = [dead_ws]

    await manager.broadcast("events", {"foo": "bar"})

    assert manager.client_count("events") == 0


def test_unknown_channel_client_count_is_zero():
    manager = ConnectionManager()
    assert manager.client_count("nonexistent-channel") == 0


# --- P1-2 regression coverage: org-scoped broadcast filtering --------------

@pytest.mark.asyncio
async def test_broadcast_only_reaches_sockets_in_the_same_org():
    manager = ConnectionManager()
    ws_a, ws_b = AsyncMock(), AsyncMock()
    await manager.connect("events", ws_a, "org-a")
    await manager.connect("events", ws_b, "org-b")

    await manager.broadcast("events", {"id": "evt-1", "organization_id": "org-a"})

    ws_a.send_text.assert_awaited_once()
    ws_b.send_text.assert_not_called()


@pytest.mark.asyncio
async def test_broadcast_without_organization_id_reaches_everyone():
    manager = ConnectionManager()
    ws_a, ws_b = AsyncMock(), AsyncMock()
    await manager.connect("system-health", ws_a, "org-a")
    await manager.connect("system-health", ws_b, "org-b")

    await manager.broadcast("system-health", {"status": "ok"})

    ws_a.send_text.assert_awaited_once()
    ws_b.send_text.assert_awaited_once()


def test_disconnect_forgets_socket_organization():
    manager = ConnectionManager()
    ws = AsyncMock()
    manager.channels["events"].append(ws)
    manager.socket_org[ws] = "org-a"
    manager.disconnect("events", ws)
    assert ws not in manager.socket_org
