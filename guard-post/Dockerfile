# syntax=docker/dockerfile:1
# Guard-post agent image. Build context: this directory. It only pulls and verifies bundles; it
# cannot reload a WAF from inside this container (no WAF node image exists yet, see cloud-brain README).
# TODO: pin the base image by digest (python:3.11-slim@sha256:...) once verified.
FROM python:3.11-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
WORKDIR /src
COPY requirements.txt ./
RUN pip install --require-hashes -r requirements.txt
COPY pyproject.toml ./
COPY guard_post ./guard_post
RUN pip install --no-deps .

FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH=/opt/venv/bin:$PATH
RUN groupadd --system --gid 10002 guardpost \
 && useradd --system --uid 10002 --gid guardpost --no-create-home --shell /usr/sbin/nologin guardpost
COPY --from=build /opt/venv /opt/venv
USER 10002:10002
# Config path comes from GUARD_POST_CONFIG (mount config, key file and state dir read-write as needed).
ENTRYPOINT ["python", "-m", "guard_post"]
CMD ["run"]
