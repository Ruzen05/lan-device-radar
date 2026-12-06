"""Tests for async TCP port probing, subnet caps, inventory alerts, and webhooks."""

from __future__ import annotations

import asyncio
import json
import socket
from pathlib import Path

import httpx
import pytest

from lan_radar.config import Settings
from lan_radar.db import Database
from lan_radar.services.alerts import AlertDispatcher
from lan_radar.services.discovery import MAX_HOSTS, DiscoveredHost, scan_subnet
from lan_radar.services.monitor import MonitorService


def _get_unused_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def test_scan_subnet_detects_ephemeral_tcp_server() -> None:
    async def _handle_client(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(_handle_client, "127.0.0.1", 0)
    open_port = int(server.sockets[0].getsockname()[1])
    closed_port = _get_unused_tcp_port()

    try:
        hosts, scanned = await scan_subnet(
            "127.0.0.1/32",
            ports=[open_port, closed_port],
            timeout=0.5,
            resolve_hostnames=False,
            arp_entries=[],
        )
    finally:
        server.close()
        await server.wait_closed()

    assert scanned == 1
    assert len(hosts) == 1
    assert hosts[0].ip_address == "127.0.0.1"
    assert hosts[0].open_ports == [open_port]


async def test_scan_subnet_caps_hosts_at_max_hosts(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _always_closed(ip: str, port: int, timeout: float = 0.6) -> bool:
        return False

    monkeypatch.setattr("lan_radar.services.discovery.probe_tcp_port", _always_closed)
    hosts, scanned = await scan_subnet(
        "10.20.0.0/16",
        ports=[80],
        timeout=0.05,
        resolve_hostnames=False,
        arp_entries=[],
    )
    assert scanned == MAX_HOSTS
    assert hosts == []


async def test_monitor_detects_unknown_device_ip_change_and_dispatches_webhooks(
    tmp_path: Path,
) -> None:
    captured_requests: list[tuple[str, dict[str, object]]] = []

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_requests.append((str(request.url), body))
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(_mock_handler)
    async with httpx.AsyncClient(transport=transport) as mock_client:
        settings = Settings(
            db_path=tmp_path / "radar.db",
            default_cidr="192.168.1.0/24",
            discord_webhook_url="https://discord.example/api/webhooks/123/abc",
            telegram_bot_token="123456:TESTTOKEN",
            telegram_chat_id="-100999",
        )
        db = Database(settings.db_path)
        await db.initialize()

        current_scan: list[DiscoveredHost] = [
            DiscoveredHost(
                ip_address="192.168.1.42",
                mac_address="B8:27:EB:11:22:33",
                hostname="pi-lab.local",
                vendor="Raspberry Pi Foundation",
                open_ports=[22, 80],
            )
        ]

        async def _fake_scanner(cidr: str, **kwargs: object) -> tuple[list[DiscoveredHost], int]:
            return list(current_scan), 254

        dispatcher = AlertDispatcher(
            discord_webhook_url=settings.discord_webhook_url,
            telegram_bot_token=settings.telegram_bot_token,
            telegram_chat_id=settings.telegram_chat_id,
            client=mock_client,
        )
        monitor = MonitorService(db, settings, dispatcher=dispatcher, scanner=_fake_scanner)

        # Pass 1: New unknown device triggers unknown_device alert + Discord & Telegram webhooks
        summary_1 = await monitor.run_scan()
        assert summary_1.devices_online == 1
        assert summary_1.new_devices_found == 1
        assert summary_1.alerts_triggered == 1
        assert summary_1.alerts[0].alert_type == "unknown_device"
        assert len(captured_requests) == 2
        assert captured_requests[0][0] == "https://discord.example/api/webhooks/123/abc"
        assert "Unknown LAN Device Detected" in str(captured_requests[0][1]["content"])
        assert captured_requests[1][0] == "https://api.telegram.org/bot123456:TESTTOKEN/sendMessage"
        assert captured_requests[1][1]["chat_id"] == "-100999"

        # Pass 2: Same device & same IP produces zero new alerts
        summary_2 = await monitor.run_scan()
        assert summary_2.new_devices_found == 0
        assert summary_2.ip_changes_detected == 0
        assert summary_2.alerts_triggered == 0
        assert len(captured_requests) == 2

        # Pass 3: Same MAC moves to a new IP -> triggers ip_changed alert + 2 more webhooks
        current_scan[0] = DiscoveredHost(
            ip_address="192.168.1.99",
            mac_address="B8:27:EB:11:22:33",
            hostname="pi-lab.local",
            vendor="Raspberry Pi Foundation",
            open_ports=[22],
        )
        summary_3 = await monitor.run_scan()
        assert summary_3.ip_changes_detected == 1
        assert summary_3.alerts_triggered == 1
        assert summary_3.alerts[0].alert_type == "ip_changed"
        assert "192.168.1.42" in summary_3.alerts[0].detail
        assert "192.168.1.99" in summary_3.alerts[0].detail
        assert len(captured_requests) == 4

        # Pass 4: Device disappears -> marked offline
        current_scan.clear()
        summary_4 = await monitor.run_scan()
        assert summary_4.devices_online == 0
        stored = await db.get_device_by_mac("B8:27:EB:11:22:33")
        assert stored is not None
        assert stored.last_status == "offline"

        await db.close()
