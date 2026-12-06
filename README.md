# LAN Device Radar

[![CI](https://github.com/Ruzen05/lan-device-radar/actions/workflows/ci.yml/badge.svg)](https://github.com/Ruzen05/lan-device-radar/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

**LAN Device Radar** is a cross-platform, asynchronous local-network discovery, hardware OUI identification, inventory monitoring, and alerting toolkit with both a Rich-powered CLI (`lan-radar`) and a dark-mode FastAPI web dashboard.

---

## Features

- **Async Subnet Scanner (`services/discovery.py`)**: Concurrent TCP port probing (`22, 80, 443, 445, 8080` by default, capped safely at `MAX_HOSTS = 256` per scan), non-blocking reverse DNS resolution, and cross-platform ARP / neighbor table correlation (`arp -a` on Windows/BSD, `/proc/net/arp` and `ip neigh` on Linux) using `subprocess.run(..., shell=False)`.
- **Built-in IEEE OUI Vendor Lookup (`services/oui.py`)**: Normalizes MAC addresses (`AA:BB:CC:DD:EE:FF`, `aa-bb-cc-dd-ee-ff`, `aabb.ccdd.eeff`, `aabbccddeeff`) and identifies 50+ common hardware, IoT, router, NAS, and hypervisor vendors with locally-administered MAC detection and `"Unknown Vendor"` fallback.
- **Persistent Async SQLite Inventory (`db.py` + `migrations/001_initial.sql`)**: WAL mode, `foreign_keys = ON`, `schema_migrations` versioning, and serialized write locking across `devices`, `scan_runs`, and `device_alerts`.
- **Anomaly Detection & Webhook Alerts (`services/monitor.py` & `services/alerts.py`)**: Detects newly seen untrusted devices (`unknown_device`) and MAC-to-IP drift (`ip_changed`), records alerts in SQLite, and optionally dispatches notifications to **Discord** and **Telegram** via `httpx.AsyncClient`.
- **Typer + Rich CLI (`cli.py`)**: `scan`, `devices`, `trust`, `untrust`, `watch`, and `serve` commands.
- **Dark-Mode Web Dashboard (`web.py`)**: Zero-CDN dark-mode FastAPI UI (`GET /`) and JSON REST API (`/api/scan`, `/api/devices`, `/api/devices/{id}/trust`, `/api/alerts`, `/api/alerts/{id}/ack`, `/health`).

---

## Quickstart

Requires Python 3.11+ and [`uv`](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/Ruzen05/lan-device-radar.git
cd lan-device-radar
uv sync --python 3.12
```

Copy the sample environment file if you want custom defaults or Discord/Telegram alerts:

```bash
cp .env.example .env
```

---

## CLI Usage

Run via `uv run lan-radar` or `uv run python -m lan_radar`:

```bash
# Inspect available commands
uv run lan-radar --help

# Scan auto-detected local /24 subnet (or pass --cidr)
uv run lan-radar scan --cidr 192.168.1.0/24

# List all tracked devices (or only untrusted/unknown devices)
uv run lan-radar devices
uv run lan-radar devices --unknown-only

# Trust a device by ID or MAC address with an optional friendly label
uv run lan-radar trust B8:27:EB:11:22:33 --label "Home Lab Pi"
uv run lan-radar untrust 1

# Continuously watch the LAN every 60 seconds
uv run lan-radar watch --interval 60

# Start the dark-mode FastAPI web dashboard (default: http://127.0.0.1:8000)
uv run lan-radar serve --host 127.0.0.1 --port 8000
```

---

## REST API Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Dark-mode LAN Discovery Dashboard UI |
| `GET` | `/health` | Service and SQLite readiness probe |
| `POST` | `/api/scan` | Trigger subnet scan (`{"cidr": "192.168.1.0/24"}` optional) |
| `GET` | `/api/devices` | List devices and summary counts (`?unknown_only=true`) |
| `POST` | `/api/devices/{id}/trust` | Update trust & optional `custom_label` |
| `GET` | `/api/alerts` | List device alerts (`?unacknowledged_only=true`) |
| `POST` | `/api/alerts/{id}/ack` | Acknowledge an alert |

---

## Configuration

All settings can be configured via environment variables or `.env`:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `LAN_RADAR_DB_PATH` | `lan_radar.db` | Path to SQLite database file |
| `LAN_RADAR_CIDR` | Auto-detected `/24` | Default IPv4 CIDR to scan |
| `LAN_RADAR_PORTS` | `22,80,443,445,8080` | Comma-separated TCP ports to probe |
| `LAN_RADAR_PROBE_TIMEOUT` | `0.6` | Per-port TCP connect timeout (seconds) |
| `LAN_RADAR_MAX_CONCURRENCY` | `128` | Max concurrent probe tasks |
| `LAN_RADAR_RESOLVE_HOSTNAMES` | `true` | Enable reverse DNS hostname lookup |
| `LAN_RADAR_WATCH_INTERVAL` | `60` | Default interval for `watch` command |
| `LAN_RADAR_HOST` | `127.0.0.1` | Web server bind address |
| `LAN_RADAR_PORT` | `8000` | Web server port |
| `LAN_RADAR_DISCORD_WEBHOOK_URL` | — | Optional Discord webhook URL |
| `LAN_RADAR_TELEGRAM_BOT_TOKEN` | — | Optional Telegram Bot API token |
| `LAN_RADAR_TELEGRAM_CHAT_ID` | — | Optional Telegram target chat ID |

---

## Docker Deployment

For accurate Layer-2 ARP table visibility on Linux hosts, run with `network_mode: host`:

```bash
docker compose up --build -d
```

---

## Development & Testing

```bash
uv run ruff format --check .
uv run ruff check .
uv run pytest -v
```

## License

MIT License — Copyright (c) 2026 Ruzen05. See [LICENSE](LICENSE).
