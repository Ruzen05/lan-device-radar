"""Application configuration loaded from environment variables and `.env`."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

DEFAULT_PORTS: tuple[int, ...] = (22, 80, 443, 445, 8080)


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int) -> int:
    if value is None or value.strip() == "":
        return default
    return int(value.strip())


def _parse_float(value: str | None, default: float) -> float:
    if value is None or value.strip() == "":
        return default
    return float(value.strip())


def _parse_ports(value: str | None, default: tuple[int, ...] = DEFAULT_PORTS) -> list[int]:
    if value is None or value.strip() == "":
        return list(default)
    ports: list[int] = []
    for raw in value.split(","):
        part = raw.strip()
        if not part:
            continue
        port = int(part)
        if not 1 <= port <= 65535:
            raise ValueError(f"Port out of valid range 1..65535: {port}")
        if port not in ports:
            ports.append(port)
    return ports or list(default)


@dataclass(slots=True)
class Settings:
    """Runtime configuration for LAN Device Radar."""

    db_path: Path = field(default_factory=lambda: Path("lan_radar.db"))
    default_cidr: str | None = None
    scan_ports: list[int] = field(default_factory=lambda: list(DEFAULT_PORTS))
    probe_timeout: float = 0.6
    max_concurrency: int = 128
    resolve_hostnames: bool = True
    watch_interval: int = 60
    web_host: str = "127.0.0.1"
    web_port: int = 8000
    discord_webhook_url: str | None = None
    telegram_bot_token: str | None = None
    telegram_chat_id: str | None = None

    @classmethod
    def from_env(cls, env_file: str | Path | None = None) -> Settings:
        """Load settings from environment variables and an optional `.env` file."""
        load_dotenv(dotenv_path=env_file, override=False)
        cidr = os.getenv("LAN_RADAR_CIDR", "").strip() or None
        discord_url = os.getenv("LAN_RADAR_DISCORD_WEBHOOK_URL", "").strip() or None
        tg_token = os.getenv("LAN_RADAR_TELEGRAM_BOT_TOKEN", "").strip() or None
        tg_chat = os.getenv("LAN_RADAR_TELEGRAM_CHAT_ID", "").strip() or None

        return cls(
            db_path=Path(os.getenv("LAN_RADAR_DB_PATH", "lan_radar.db")),
            default_cidr=cidr,
            scan_ports=_parse_ports(os.getenv("LAN_RADAR_PORTS")),
            probe_timeout=_parse_float(os.getenv("LAN_RADAR_PROBE_TIMEOUT"), 0.6),
            max_concurrency=_parse_int(os.getenv("LAN_RADAR_MAX_CONCURRENCY"), 128),
            resolve_hostnames=_parse_bool(os.getenv("LAN_RADAR_RESOLVE_HOSTNAMES"), True),
            watch_interval=_parse_int(os.getenv("LAN_RADAR_WATCH_INTERVAL"), 60),
            web_host=os.getenv("LAN_RADAR_HOST", "127.0.0.1").strip() or "127.0.0.1",
            web_port=_parse_int(os.getenv("LAN_RADAR_PORT"), 8000),
            discord_webhook_url=discord_url,
            telegram_bot_token=tg_token,
            telegram_chat_id=tg_chat,
        )
