FROM python:3.12-slim@sha256:9f3b8c587966e5f5a553467780f8911d5e19a811a26c6340147f9b9f8f856d72

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 harness \
    && useradd --uid 10001 --gid 10001 --create-home --shell /bin/sh harness

COPY pyproject.toml README.md ./
COPY src ./src
COPY config ./config
COPY policies ./policies

RUN pip install --no-cache-dir -e . \
    && chown -R harness:harness /app

USER harness

EXPOSE 8787

CMD ["harness", "dashboard", "--host", "0.0.0.0", "--port", "8787"]
