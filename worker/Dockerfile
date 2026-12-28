# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

WORKDIR /src

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

RUN --mount=type=bind,source=requirements.txt,target=requirements.txt \
    --mount=type=cache,target=/root/.cache/pip \
    pip install --no-compile -r requirements.txt \
    && rm -rf /opt/venv/lib/python*/site-packages/pip* /opt/venv/bin/pip*

FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.source="https://github.com/Unified-DevSecOps-Security-Gate/securescan-platform"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

WORKDIR /worker

RUN addgroup --system --gid 10001 workergroup \
    && adduser --system --uid 10001 --ingroup workergroup workeruser

COPY --from=builder --chown=10001:10001 /opt/venv /opt/venv
COPY --chown=10001:10001 . .

USER workeruser

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import pathlib, sys; sys.exit(0 if any('app.runner' in p.read_text(errors='ignore') for p in pathlib.Path('/proc').glob('[0-9]*/cmdline')) else 1)"]

CMD ["python", "-m", "app.runner"]
