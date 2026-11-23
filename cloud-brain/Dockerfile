# syntax=docker/dockerfile:1
# Gateway + scheduler image. Build context: this directory.
# TODO: pin the base image by digest (python:3.11-slim@sha256:...) once verified; see README.
FROM python:3.15-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
WORKDIR /src
COPY requirements.txt ./
RUN pip install --require-hashes -r requirements.txt
COPY pyproject.toml ./
COPY gateway ./gateway
RUN pip install --no-deps .

FROM python:3.15-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH=/opt/venv/bin:$PATH \
    UVICORN_HOST=0.0.0.0 UVICORN_PORT=8000 UVICORN_WORKERS=2
RUN groupadd --system --gid 10001 skynet \
 && useradd --system --uid 10001 --gid skynet --no-create-home --shell /usr/sbin/nologin skynet
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
# migrations run as a one-off: docker compose run --rm gateway alembic upgrade head
COPY alembic.ini ./
COPY alembic ./alembic
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import os,urllib.request as u; u.urlopen('http://127.0.0.1:'+os.environ['UVICORN_PORT']+'/healthz', timeout=3)"]
# Workers come from UVICORN_WORKERS. Proxy headers stay OFF: client IPs are resolved in the app
# from SKYNET_TRUSTED_PROXIES / SKYNET_TRUSTED_PROXY_HOPS. Scheduler: override with
# ["python", "-m", "gateway.intel", "serve"].
CMD ["uvicorn", "gateway.app:create_app", "--factory", "--no-proxy-headers"]
