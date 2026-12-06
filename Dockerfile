FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 net-tools \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN uv sync --no-dev --no-editable

ENV LAN_RADAR_DB_PATH=/data/lan_radar.db \
    LAN_RADAR_HOST=0.0.0.0 \
    LAN_RADAR_PORT=8000

VOLUME ["/data"]
EXPOSE 8000

CMD ["uv", "run", "--no-dev", "lan-radar", "serve", "--host", "0.0.0.0", "--port", "8000"]
