"""Inventory reconciliation, anomaly detection, and alert coordination."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from lan_radar.config import Settings
from lan_radar.db import AlertRecord, Database, DeviceRecord, utc_now_iso
from lan_radar.services.alerts import AlertDispatcher
from lan_radar.services.discovery import DiscoveredHost, detect_default_cidr, scan_subnet

ScannerFn = Callable[..., Awaitable[tuple[list[DiscoveredHost], int]]]


@dataclass(slots=True)
class ScanSummary:
    """Result summary produced by a complete discovery and reconciliation pass."""

    scan_run_id: int
    cidr: str
    hosts_scanned: int
    devices_online: int
    new_devices_found: int
    ip_changes_detected: int
    alerts_triggered: int
    devices: list[DeviceRecord] = field(default_factory=list)
    alerts: list[AlertRecord] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the scan summary to a JSON-compatible dictionary."""
        return {
            "scan_run_id": self.scan_run_id,
            "cidr": self.cidr,
            "hosts_scanned": self.hosts_scanned,
            "devices_online": self.devices_online,
            "new_devices_found": self.new_devices_found,
            "ip_changes_detected": self.ip_changes_detected,
            "alerts_triggered": self.alerts_triggered,
            "devices": [d.to_dict() for d in self.devices],
            "alerts": [a.to_dict() for a in self.alerts],
        }


class MonitorService:
    """Coordinates network discovery, SQLite inventory reconciliation, and alerting."""

    def __init__(
        self,
        db: Database,
        settings: Settings,
        *,
        dispatcher: AlertDispatcher | None = None,
        scanner: ScannerFn = scan_subnet,
    ) -> None:
        self.db = db
        self.settings = settings
        self.dispatcher = dispatcher or AlertDispatcher(
            discord_webhook_url=settings.discord_webhook_url,
            telegram_bot_token=settings.telegram_bot_token,
            telegram_chat_id=settings.telegram_chat_id,
        )
        self.scanner = scanner

    async def run_scan(
        self,
        cidr: str | None = None,
        *,
        ports: list[int] | None = None,
        timeout: float | None = None,
        resolve_hostnames: bool | None = None,
    ) -> ScanSummary:
        """Execute a subnet scan, reconcile SQLite inventory, and emit alerts."""
        target_cidr = cidr or self.settings.default_cidr or detect_default_cidr()
        target_ports = ports if ports is not None else self.settings.scan_ports
        probe_timeout = timeout if timeout is not None else self.settings.probe_timeout
        do_dns = (
            resolve_hostnames if resolve_hostnames is not None else self.settings.resolve_hostnames
        )

        scan_run = await self.db.create_scan_run(target_cidr)
        try:
            discovered, hosts_scanned = await self.scanner(
                target_cidr,
                ports=target_ports,
                timeout=probe_timeout,
                max_concurrency=self.settings.max_concurrency,
                resolve_hostnames=do_dns,
            )

            seen_at = utc_now_iso()
            seen_macs: set[str] = set()
            reconciled_devices: list[DeviceRecord] = []
            triggered_alerts: list[AlertRecord] = []
            new_devices = 0
            ip_changes = 0

            for host in discovered:
                seen_macs.add(host.mac_address)
                record, is_new, prev_ip = await self.db.upsert_device(
                    mac_address=host.mac_address,
                    ip_address=host.ip_address,
                    hostname=host.hostname,
                    vendor=host.vendor,
                    open_ports=host.open_ports,
                    seen_at=seen_at,
                    status="online",
                )
                reconciled_devices.append(record)

                if is_new:
                    new_devices += 1
                    ports_text = (
                        ", ".join(str(p) for p in host.open_ports) if host.open_ports else "none"
                    )
                    detail = (
                        f"New untrusted device {host.ip_address} ({host.mac_address}, "
                        f"{host.vendor}, open ports: {ports_text})"
                    )
                    alert = await self.db.create_alert(
                        device_id=record.id,
                        alert_type="unknown_device",
                        detail=detail,
                        created_at=seen_at,
                    )
                    triggered_alerts.append(alert)
                    await self.dispatcher.send_alert(alert)
                elif prev_ip is not None:
                    ip_changes += 1
                    detail = (
                        f"Device {host.mac_address} ({record.custom_label or host.vendor}) "
                        f"changed IP from {prev_ip} to {host.ip_address}"
                    )
                    alert = await self.db.create_alert(
                        device_id=record.id,
                        alert_type="ip_changed",
                        detail=detail,
                        created_at=seen_at,
                    )
                    triggered_alerts.append(alert)
                    await self.dispatcher.send_alert(alert)

            await self.db.mark_offline_except(seen_macs)
            await self.db.complete_scan_run(
                scan_run.id,
                hosts_scanned=hosts_scanned,
                devices_online=len(reconciled_devices),
                new_devices_found=new_devices,
                alerts_triggered=len(triggered_alerts),
                status="completed",
            )

            return ScanSummary(
                scan_run_id=scan_run.id,
                cidr=target_cidr,
                hosts_scanned=hosts_scanned,
                devices_online=len(reconciled_devices),
                new_devices_found=new_devices,
                ip_changes_detected=ip_changes,
                alerts_triggered=len(triggered_alerts),
                devices=reconciled_devices,
                alerts=triggered_alerts,
            )
        except Exception:
            await self.db.complete_scan_run(
                scan_run.id,
                hosts_scanned=0,
                devices_online=0,
                new_devices_found=0,
                alerts_triggered=0,
                status="failed",
            )
            raise
