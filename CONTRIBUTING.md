# Contributing to LAN Device Radar

Thank you for your interest in contributing to **LAN Device Radar**!

## Development Setup

1. Ensure Python 3.11+ and [`uv`](https://docs.astral.sh/uv/) are installed.
2. Sync dependencies including the `dev` group:
   ```bash
   uv sync --python 3.12
   ```

## Code Quality & Standards

- **Zero `shell=True`**: All subprocess invocations must pass explicit argument lists with `shell=False`.
- **Async correctness**: Use `asyncio` primitives and `Database` write locks for SQLite operations.
- **Formatting & Linting**:
  ```bash
  uv run ruff format .
  uv run ruff check .
  ```
- **Testing**:
  ```bash
  uv run pytest -v
  ```
  All pull requests should include unit or integration tests covering new features or bug fixes.

## Pull Request Process

1. Create a feature branch from `main`.
2. Ensure `ruff format --check .`, `ruff check .`, and `pytest -v` pass cleanly.
3. Open a pull request with a clear summary of changes and test coverage.
