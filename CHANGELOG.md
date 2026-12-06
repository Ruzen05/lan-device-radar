# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-06

### Added
- Initial release of `lan_radar` (`lan-device-radar`).
- Async SQLite inventory storage (`devices`, `scan_runs`, `device_alerts`, `schema_migrations`) with WAL mode, foreign keys, and serialized write lock.
- Built-in IEEE OUI MAC vendor lookup table (`services/oui.py`) with normalized MAC parser.
- Cross-platform ARP parser (`services/discovery.py`) supporting Windows `arp -a`, Linux `/proc/net/arp`, Linux `ip neigh`, and BSD `arp -a` without `shell=True`.
- Concurrent async TCP subnet scanner (`MAX_HOSTS = 256`) with reverse DNS lookup and ARP correlation.
- Inventory monitor and Discord/Telegram webhook alerting (`services/monitor.py`, `services/alerts.py`).
- Typer + Rich CLI (`scan`, `devices`, `trust`, `untrust`, `watch`, `serve`).
- FastAPI dark-mode LAN Discovery Dashboard and REST API (`web.py`).
- Automated test suite (`pytest`, `pytest-asyncio`) and GitHub Actions CI workflow.
