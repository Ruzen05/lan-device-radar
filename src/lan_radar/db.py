"""Async SQLite persistence layer with WAL mode, migrations, and serialized writes."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiosqlite

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(UTC).replace(microsecond=0).isoformat()


@dataclass(slots=True)
class DeviceRecord:
    """Persistent LAN device record."""

    id: int
    mac_address: str
    ip_address: str
    hostname: str | None
    vendor: str
    open_ports: list[int]
    is_trusted: bool
    custom_label: str | None
    first_seen_at: str
    last_seen_at: str
    last_status: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the device record to a JSON-compatible dictionary."""
        return {
            "id": self.id,
            "mac_address": self.mac_address,
            "ip_address": self.ip_address,
            "hostname": self.hostname,
            "vendor": self.vendor,
            "open_ports": self.open_ports,
            "is_trusted": self.is_trusted,
            "custom_label": self.custom_label,
            "first_seen_at": self.first_seen_at,
            "last_seen_at": self.last_seen_at,
            "last_status": self.last_status,
        }


@dataclass(slots=True)
class ScanRunRecord:
    """Persistent scan execution record."""

    id: int
    cidr: str
    started_at: str
    finished_at: str | None
    hosts_scanned: int
    devices_online: int
    new_devices_found: int
    alerts_triggered: int
    status: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the scan run to a JSON-compatible dictionary."""
        return {
            "id": self.id,
            "cidr": self.cidr,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "hosts_scanned": self.hosts_scanned,
            "devices_online": self.devices_online,
            "new_devices_found": self.new_devices_found,
            "alerts_triggered": self.alerts_triggered,
            "status": self.status,
        }


@dataclass(slots=True)
class AlertRecord:
    """Persistent alert record joined with basic device identity."""

    id: int
    device_id: int
    alert_type: str
    detail: str
    acknowledged: bool
    created_at: str
    mac_address: str | None = None
    ip_address: str | None = None
    hostname: str | None = None
    custom_label: str | None = None
    vendor: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the alert record to a JSON-compatible dictionary."""
        return {
            "id": self.id,
            "device_id": self.device_id,
            "alert_type": self.alert_type,
            "detail": self.detail,
            "acknowledged": self.acknowledged,
            "created_at": self.created_at,
            "mac_address": self.mac_address,
            "ip_address": self.ip_address,
            "hostname": self.hostname,
            "custom_label": self.custom_label,
            "vendor": self.vendor,
        }


@dataclass(slots=True)
class InventorySummary:
    """Aggregate device and alert counters for CLI and dashboard views."""

    total_devices: int
    online_devices: int
    trusted_devices: int
    unknown_devices: int
    unacknowledged_alerts: int

    def to_dict(self) -> dict[str, int]:
        """Serialize summary counters to a dictionary."""
        return {
            "total_devices": self.total_devices,
            "online_devices": self.online_devices,
            "trusted_devices": self.trusted_devices,
            "unknown_devices": self.unknown_devices,
            "unacknowledged_alerts": self.unacknowledged_alerts,
        }


def _row_to_device(row: aiosqlite.Row) -> DeviceRecord:
    try:
        ports = [int(p) for p in json.loads(row["open_ports_json"] or "[]")]
    except (TypeError, ValueError):
        ports = []
    return DeviceRecord(
        id=int(row["id"]),
        mac_address=str(row["mac_address"]),
        ip_address=str(row["ip_address"]),
        hostname=row["hostname"],
        vendor=str(row["vendor"]),
        open_ports=ports,
        is_trusted=bool(row["is_trusted"]),
        custom_label=row["custom_label"],
        first_seen_at=str(row["first_seen_at"]),
        last_seen_at=str(row["last_seen_at"]),
        last_status=str(row["last_status"]),
    )


def _row_to_scan_run(row: aiosqlite.Row) -> ScanRunRecord:
    return ScanRunRecord(
        id=int(row["id"]),
        cidr=str(row["cidr"]),
        started_at=str(row["started_at"]),
        finished_at=row["finished_at"],
        hosts_scanned=int(row["hosts_scanned"]),
        devices_online=int(row["devices_online"]),
        new_devices_found=int(row["new_devices_found"]),
        alerts_triggered=int(row["alerts_triggered"]),
        status=str(row["status"]),
    )


def _row_to_alert(row: aiosqlite.Row) -> AlertRecord:
    keys = set(row.keys())
    return AlertRecord(
        id=int(row["id"]),
        device_id=int(row["device_id"]),
        alert_type=str(row["alert_type"]),
        detail=str(row["detail"]),
        acknowledged=bool(row["acknowledged"]),
        created_at=str(row["created_at"]),
        mac_address=row["mac_address"] if "mac_address" in keys else None,
        ip_address=row["ip_address"] if "ip_address" in keys else None,
        hostname=row["hostname"] if "hostname" in keys else None,
        custom_label=row["custom_label"] if "custom_label" in keys else None,
        vendor=row["vendor"] if "vendor" in keys else None,
    )


class Database:
    """Async SQLite database wrapper with WAL mode, migrations, and serialized writes."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self._conn: aiosqlite.Connection | None = None
        self._write_lock = asyncio.Lock()

    @property
    def is_connected(self) -> bool:
        """Return whether the database connection is currently open."""
        return self._conn is not None

    async def initialize(self) -> None:
        """Open SQLite connection, configure pragmas, and apply pending SQL migrations."""
        if self._conn is not None:
            return
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = await aiosqlite.connect(self.db_path)
        conn.row_factory = aiosqlite.Row
        await conn.execute("PRAGMA journal_mode = WAL;")
        await conn.execute("PRAGMA foreign_keys = ON;")
        await conn.execute("PRAGMA busy_timeout = 5000;")
        await conn.commit()
        self._conn = conn
        await self._apply_migrations()

    async def close(self) -> None:
        """Close the active SQLite connection."""
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    def _require_conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database is not initialized. Call await db.initialize() first.")
        return self._conn

    async def _apply_migrations(self) -> None:
        conn = self._require_conn()
        async with self._write_lock:
            await conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version TEXT PRIMARY KEY,
                    applied_at TEXT NOT NULL
                );
                """
            )
            await conn.commit()

            cursor = await conn.execute("SELECT version FROM schema_migrations;")
            applied = {str(row["version"]) for row in await cursor.fetchall()}

            migration_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
            for migration_file in migration_files:
                version = migration_file.stem
                if version in applied:
                    continue
                sql = migration_file.read_text(encoding="utf-8")
                await conn.executescript(sql)
                await conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?);",
                    (version, utc_now_iso()),
                )
                await conn.commit()

    async def get_device_by_mac(self, mac_address: str) -> DeviceRecord | None:
        """Fetch a device by its normalized MAC address."""
        conn = self._require_conn()
        cursor = await conn.execute(
            "SELECT * FROM devices WHERE mac_address = ?;",
            (mac_address,),
        )
        row = await cursor.fetchone()
        return _row_to_device(row) if row else None

    async def get_device_by_id(self, device_id: int) -> DeviceRecord | None:
        """Fetch a device by primary key ID."""
        conn = self._require_conn()
        cursor = await conn.execute(
            "SELECT * FROM devices WHERE id = ?;",
            (device_id,),
        )
        row = await cursor.fetchone()
        return _row_to_device(row) if row else None

    async def find_device(self, identifier: str | int) -> DeviceRecord | None:
        """Find a device by numeric ID or MAC address (any common formatting)."""
        from lan_radar.services.oui import normalize_mac

        if isinstance(identifier, int) or str(identifier).isdigit():
            device = await self.get_device_by_id(int(identifier))
            if device is not None:
                return device
        try:
            normalized = normalize_mac(str(identifier))
        except ValueError:
            return None
        return await self.get_device_by_mac(normalized)

    async def upsert_device(
        self,
        *,
        mac_address: str,
        ip_address: str,
        hostname: str | None,
        vendor: str,
        open_ports: list[int],
        seen_at: str | None = None,
        status: str = "online",
    ) -> tuple[DeviceRecord, bool, str | None]:
        """Insert or update a device.

        Returns `(record, is_new, previous_ip_if_changed)`.
        """
        conn = self._require_conn()
        timestamp = seen_at or utc_now_iso()
        ports_json = json.dumps(sorted(set(open_ports)))

        async with self._write_lock:
            cursor = await conn.execute(
                "SELECT * FROM devices WHERE mac_address = ?;",
                (mac_address,),
            )
            existing = await cursor.fetchone()
            if existing is None:
                cur = await conn.execute(
                    """
                    INSERT INTO devices (
                        mac_address, ip_address, hostname, vendor, open_ports_json,
                        is_trusted, custom_label, first_seen_at, last_seen_at, last_status
                    )
                    VALUES (?, ?, ?, ?, ?, 0, NULL, ?, ?, ?);
                    """,
                    (
                        mac_address,
                        ip_address,
                        hostname,
                        vendor,
                        ports_json,
                        timestamp,
                        timestamp,
                        status,
                    ),
                )
                await conn.commit()
                created = await self.get_device_by_id(int(cur.lastrowid))
                assert created is not None
                return created, True, None

            prev_ip = str(existing["ip_address"])
            ip_changed_from = prev_ip if prev_ip != ip_address else None
            effective_hostname = hostname if hostname else existing["hostname"]
            effective_vendor = (
                vendor if vendor and vendor != "Unknown Vendor" else existing["vendor"]
            )
            await conn.execute(
                """
                UPDATE devices
                SET ip_address = ?,
                    hostname = ?,
                    vendor = ?,
                    open_ports_json = ?,
                    last_seen_at = ?,
                    last_status = ?
                WHERE id = ?;
                """,
                (
                    ip_address,
                    effective_hostname,
                    effective_vendor,
                    ports_json,
                    timestamp,
                    status,
                    int(existing["id"]),
                ),
            )
            await conn.commit()
            updated = await self.get_device_by_id(int(existing["id"]))
            assert updated is not None
            return updated, False, ip_changed_from

    async def mark_offline_except(self, online_macs: set[str]) -> int:
        """Mark devices not observed in the latest scan as `offline`."""
        conn = self._require_conn()
        async with self._write_lock:
            if not online_macs:
                cur = await conn.execute(
                    "UPDATE devices SET last_status = 'offline' WHERE last_status != 'offline';"
                )
            else:
                placeholders = ",".join("?" for _ in online_macs)
                cur = await conn.execute(
                    f"""
                    UPDATE devices
                    SET last_status = 'offline'
                    WHERE last_status != 'offline'
                      AND mac_address NOT IN ({placeholders});
                    """,
                    tuple(sorted(online_macs)),
                )
            await conn.commit()
            return cur.rowcount or 0

    async def list_devices(self, *, unknown_only: bool = False) -> list[DeviceRecord]:
        """List all tracked devices, optionally filtering to untrusted/unknown devices."""
        conn = self._require_conn()
        query = "SELECT * FROM devices"
        params: tuple[Any, ...] = ()
        if unknown_only:
            query += " WHERE is_trusted = 0"
        query += " ORDER BY CASE last_status WHEN 'online' THEN 0 ELSE 1 END, id ASC;"
        cursor = await conn.execute(query, params)
        rows = await cursor.fetchall()
        return [_row_to_device(row) for row in rows]

    async def set_device_trust(
        self,
        identifier: str | int,
        *,
        trusted: bool,
        custom_label: str | None = None,
    ) -> DeviceRecord | None:
        """Update trust status (and optionally custom label) for a device."""
        device = await self.find_device(identifier)
        if device is None:
            return None
        conn = self._require_conn()
        async with self._write_lock:
            if custom_label is not None:
                label_val = custom_label.strip() or None
                await conn.execute(
                    "UPDATE devices SET is_trusted = ?, custom_label = ? WHERE id = ?;",
                    (1 if trusted else 0, label_val, device.id),
                )
            else:
                await conn.execute(
                    "UPDATE devices SET is_trusted = ? WHERE id = ?;",
                    (1 if trusted else 0, device.id),
                )
            await conn.commit()
        return await self.get_device_by_id(device.id)

    async def create_scan_run(self, cidr: str, started_at: str | None = None) -> ScanRunRecord:
        """Create a new scan run entry in `running` state."""
        conn = self._require_conn()
        ts = started_at or utc_now_iso()
        async with self._write_lock:
            cur = await conn.execute(
                "INSERT INTO scan_runs (cidr, started_at, status) VALUES (?, ?, 'running');",
                (cidr, ts),
            )
            await conn.commit()
            cursor = await conn.execute("SELECT * FROM scan_runs WHERE id = ?;", (cur.lastrowid,))
            row = await cursor.fetchone()
            assert row is not None
            return _row_to_scan_run(row)

    async def complete_scan_run(
        self,
        scan_run_id: int,
        *,
        hosts_scanned: int,
        devices_online: int,
        new_devices_found: int,
        alerts_triggered: int,
        status: str = "completed",
        finished_at: str | None = None,
    ) -> ScanRunRecord:
        """Finalize a scan run record with summary metrics."""
        conn = self._require_conn()
        ts = finished_at or utc_now_iso()
        async with self._write_lock:
            await conn.execute(
                """
                UPDATE scan_runs
                SET finished_at = ?,
                    hosts_scanned = ?,
                    devices_online = ?,
                    new_devices_found = ?,
                    alerts_triggered = ?,
                    status = ?
                WHERE id = ?;
                """,
                (
                    ts,
                    hosts_scanned,
                    devices_online,
                    new_devices_found,
                    alerts_triggered,
                    status,
                    scan_run_id,
                ),
            )
            await conn.commit()
            cursor = await conn.execute("SELECT * FROM scan_runs WHERE id = ?;", (scan_run_id,))
            row = await cursor.fetchone()
            assert row is not None
            return _row_to_scan_run(row)

    async def list_scan_runs(self, limit: int = 20) -> list[ScanRunRecord]:
        """Return recent scan runs in reverse chronological order."""
        conn = self._require_conn()
        cursor = await conn.execute(
            "SELECT * FROM scan_runs ORDER BY id DESC LIMIT ?;",
            (limit,),
        )
        return [_row_to_scan_run(row) for row in await cursor.fetchall()]

    async def create_alert(
        self,
        *,
        device_id: int,
        alert_type: str,
        detail: str,
        created_at: str | None = None,
    ) -> AlertRecord:
        """Persist a new device alert (`unknown_device` or `ip_changed`)."""
        conn = self._require_conn()
        ts = created_at or utc_now_iso()
        async with self._write_lock:
            cur = await conn.execute(
                """
                INSERT INTO device_alerts (device_id, alert_type, detail, acknowledged, created_at)
                VALUES (?, ?, ?, 0, ?);
                """,
                (device_id, alert_type, detail, ts),
            )
            await conn.commit()
            cursor = await conn.execute(
                """
                SELECT a.*, d.mac_address, d.ip_address, d.hostname, d.custom_label, d.vendor
                FROM device_alerts a
                JOIN devices d ON d.id = a.device_id
                WHERE a.id = ?;
                """,
                (cur.lastrowid,),
            )
            row = await cursor.fetchone()
            assert row is not None
            return _row_to_alert(row)

    async def list_alerts(
        self,
        *,
        unacknowledged_only: bool = False,
        limit: int = 100,
    ) -> list[AlertRecord]:
        """List device alerts joined with device identity metadata."""
        conn = self._require_conn()
        query = """
            SELECT a.*, d.mac_address, d.ip_address, d.hostname, d.custom_label, d.vendor
            FROM device_alerts a
            JOIN devices d ON d.id = a.device_id
        """
        if unacknowledged_only:
            query += " WHERE a.acknowledged = 0"
        query += " ORDER BY a.id DESC LIMIT ?;"
        cursor = await conn.execute(query, (limit,))
        return [_row_to_alert(row) for row in await cursor.fetchall()]

    async def acknowledge_alert(self, alert_id: int) -> AlertRecord | None:
        """Mark an alert as acknowledged and return the updated record."""
        conn = self._require_conn()
        async with self._write_lock:
            cur = await conn.execute(
                "UPDATE device_alerts SET acknowledged = 1 WHERE id = ?;",
                (alert_id,),
            )
            await conn.commit()
            if (cur.rowcount or 0) == 0:
                return None
        cursor = await conn.execute(
            """
            SELECT a.*, d.mac_address, d.ip_address, d.hostname, d.custom_label, d.vendor
            FROM device_alerts a
            JOIN devices d ON d.id = a.device_id
            WHERE a.id = ?;
            """,
            (alert_id,),
        )
        row = await cursor.fetchone()
        return _row_to_alert(row) if row else None

    async def get_summary(self) -> InventorySummary:
        """Compute aggregate device and alert counts."""
        conn = self._require_conn()
        dev_cursor = await conn.execute(
            """
            SELECT
                COUNT(*) AS total_devices,
                COALESCE(SUM(CASE WHEN last_status = 'online' THEN 1 ELSE 0 END), 0)
                    AS online_devices,
                COALESCE(SUM(CASE WHEN is_trusted = 1 THEN 1 ELSE 0 END), 0)
                    AS trusted_devices,
                COALESCE(SUM(CASE WHEN is_trusted = 0 THEN 1 ELSE 0 END), 0)
                    AS unknown_devices
            FROM devices;
            """
        )
        dev_row = await dev_cursor.fetchone()
        alert_cursor = await conn.execute(
            "SELECT COUNT(*) AS unacknowledged_alerts FROM device_alerts WHERE acknowledged = 0;"
        )
        alert_row = await alert_cursor.fetchone()
        assert dev_row is not None and alert_row is not None
        return InventorySummary(
            total_devices=int(dev_row["total_devices"]),
            online_devices=int(dev_row["online_devices"]),
            trusted_devices=int(dev_row["trusted_devices"]),
            unknown_devices=int(dev_row["unknown_devices"]),
            unacknowledged_alerts=int(alert_row["unacknowledged_alerts"]),
        )
