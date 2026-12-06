"""Tests for the FastAPI LAN Discovery Dashboard and REST endpoints."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from lan_radar.config import Settings
from lan_radar.db import Database
from lan_radar.services.discovery import DiscoveredHost
from lan_radar.services.monitor import MonitorService
from lan_radar.web import create_app


def _build_test_client(tmp_path: Path) -> TestClient:
    settings = Settings(db_path=tmp_path / "web_test.db", default_cidr="192.168.50.0/24")
    sample_hosts = [
        DiscoveredHost(
            ip_address="192.168.50.1",
            mac_address="50:C7:BF:AA:BB:CC",
            hostname="router.lan",
            vendor="TP-Link Technologies",
            open_ports=[80, 443],
        ),
        DiscoveredHost(
            ip_address="192.168.50.25",
            mac_address="24:0A:C4:11:22:33",
            hostname="esp-sensor.lan",
            vendor="Espressif Inc.",
            open_ports=[8080],
        ),
    ]

    async def _fake_scanner(cidr: str, **kwargs: object) -> tuple[list[DiscoveredHost], int]:
        return list(sample_hosts), 254

    def _monitor_factory(db: Database, cfg: Settings) -> MonitorService:
        return MonitorService(db, cfg, scanner=_fake_scanner)

    app = create_app(settings=settings, monitor_factory=_monitor_factory)
    return TestClient(app)


def test_health_and_dashboard_html(tmp_path: Path) -> None:
    with _build_test_client(tmp_path) as client:
        health_resp = client.get("/health")
        assert health_resp.status_code == 200
        assert health_resp.json()["status"] == "ok"
        assert health_resp.json()["db_ready"] is True

        dash_resp = client.get("/")
        assert dash_resp.status_code == 200
        assert "LAN Device Radar" in dash_resp.text
        assert "/api/scan" in dash_resp.text


def test_scan_trust_and_alert_ack_lifecycle(tmp_path: Path) -> None:
    with _build_test_client(tmp_path) as client:
        # Trigger scan via API
        scan_resp = client.post("/api/scan", json={"cidr": "192.168.50.0/24"})
        assert scan_resp.status_code == 200
        scan_data = scan_resp.json()
        assert scan_data["devices_online"] == 2
        assert scan_data["new_devices_found"] == 2
        assert scan_data["alerts_triggered"] == 2

        # Check devices and summary counts
        devices_resp = client.get("/api/devices")
        assert devices_resp.status_code == 200
        payload = devices_resp.json()
        assert payload["summary"]["online_devices"] == 2
        assert payload["summary"]["unknown_devices"] == 2
        assert payload["summary"]["trusted_devices"] == 0
        assert payload["summary"]["unacknowledged_alerts"] == 2

        first_id = payload["devices"][0]["id"]

        # Trust first device with a custom label
        trust_resp = client.post(
            f"/api/devices/{first_id}/trust",
            json={"trusted": True, "custom_label": "Core Gateway"},
        )
        assert trust_resp.status_code == 200
        assert trust_resp.json()["is_trusted"] is True
        assert trust_resp.json()["custom_label"] == "Core Gateway"

        # Filter unknown_only should now return 1 device
        unknown_resp = client.get("/api/devices?unknown_only=true")
        assert unknown_resp.status_code == 200
        assert len(unknown_resp.json()["devices"]) == 1
        assert unknown_resp.json()["summary"]["trusted_devices"] == 1

        # Fetch alerts and acknowledge one
        alerts_resp = client.get("/api/alerts?unacknowledged_only=true")
        assert alerts_resp.status_code == 200
        alerts = alerts_resp.json()["alerts"]
        assert len(alerts) == 2

        ack_resp = client.post(f"/api/alerts/{alerts[0]['id']}/ack")
        assert ack_resp.status_code == 200
        assert ack_resp.json()["acknowledged"] is True

        # Missing resources return 404
        assert client.post("/api/devices/9999/trust").status_code == 404
        assert client.post("/api/alerts/9999/ack").status_code == 404
