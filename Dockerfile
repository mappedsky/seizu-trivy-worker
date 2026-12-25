# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Scans container images for Seizu: Trivy's released binary plus a small Temporal
# activity worker. Every input is pinned: images by digest, Python packages by hash
# from uv.lock.

FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

# This repository's version starts with this release. Upgrading it: README.md.
FROM ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy

# Looks up which image a tag or a multi-platform index stands for, with the registry library
# and sign-in methods Trivy has. Trivy's own commands can't.
FROM gcr.io/go-containerregistry/krane:v0.22.1@sha256:40ee42816caca2db6f55da7587ee197cac76999681419ba73ad17562362523bd AS krane

FROM python:3.14-slim-trixie@sha256:f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=krane /ko-app/krane /usr/local/bin/krane

# The worker owns only its home, Trivy's cache and a directory for reports.
RUN useradd --uid 10001 --user-group --home-dir /home/trivy --create-home --shell /usr/sbin/nologin trivy \
 && install -d -m 0755 /opt/seizu /opt/seizu/seizu_trivy_worker /etc/trivy/docker \
 && install -d -m 0755 -o trivy -g trivy /var/cache/trivy /var/lib/trivy /var/lib/trivy/reports

# Wheels only, into the image's Python.
RUN --mount=from=uv,source=/uv,target=/usr/local/bin/uv-build \
    --mount=type=bind,source=pyproject.toml,target=/build/pyproject.toml \
    --mount=type=bind,source=uv.lock,target=/build/uv.lock \
    --mount=type=tmpfs,target=/tmp \
    uv-build export --project /build --python "$(command -v python)" --frozen --no-dev \
        --no-emit-project --format requirements-txt --output-file /tmp/requirements.txt \
 && uv-build pip install --python "$(command -v python)" --system --no-cache \
        --require-hashes --no-deps --only-binary :all: --compile-bytecode \
        --requirement /tmp/requirements.txt

COPY --chmod=0644 seizu_trivy_worker/*.py /opt/seizu/seizu_trivy_worker/
ARG WORKER_VERSION=dev
RUN printf '%s\n' "$WORKER_VERSION" > /opt/seizu/seizu_trivy_worker/_version
LABEL org.opencontainers.image.version="$WORKER_VERSION"
ENV PYTHONPATH=/opt/seizu \
    PYTHONDONTWRITEBYTECODE=1 \
    HOME=/home/trivy \
    DOCKER_CONFIG=/etc/trivy/docker

USER 10001
RUN python -c "import seizu_trivy_worker.worker" && trivy --version && krane version
CMD ["python", "-m", "seizu_trivy_worker.worker"]
