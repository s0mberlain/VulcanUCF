# syntax=docker/dockerfile:1

# ---- Stage 1: build the frontend ----
# Base images pinned by digest (security audit 2026-12-13, L-2); Dependabot proposes updates.
FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS frontend
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund --ignore-scripts
COPY frontend/ ./
# the user guide and its screenshots are bundled into the Help page
COPY docs/user-guide.md /docs/user-guide.md
COPY docs/screenshots /docs/screenshots
RUN npm run build

# ---- Stage 2: runtime (API + static SPA in one process) ----
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime

# DATABASE_URL keeps the file name magma.db from before the rename to Vulcan UCF, so existing
# /data volumes keep working.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    STATIC_DIR=/app/static \
    DATABASE_URL=sqlite:////data/magma.db

# git + ssh for the optional git repository sync of the rule configurations
RUN apt-get update && apt-get install -y --no-install-recommends git openssh-client \
    && rm -rf /var/lib/apt/lists/*

# The first system user of the image, so it gets the same uid (999) as the earlier `magma` user
# and files in existing /data volumes stay writable.
RUN groupadd --system vulcan && useradd --system --gid vulcan --home /app vulcan \
    && mkdir -p /data && chown vulcan:vulcan /data

WORKDIR /app
# Dependencies from the lock file, every file checked against its hash (security audit
# 2026-12-13, L-1); then the app itself without resolving anything again.
COPY backend/requirements.lock ./
RUN pip install --require-hashes -r requirements.lock
COPY backend/pyproject.toml ./
COPY backend/app ./app
RUN pip install --no-deps .

COPY --from=frontend /build/dist ./static

# Which version this image is (app/buildinfo.py): `git describe` output, commit and build time.
# Filled in by CI and scripts/build.sh; a plain `docker build` leaves them empty ("unknown").
# Late in the file, so a new commit does not rebuild the layers above.
ARG APP_VERSION=""
ARG GIT_COMMIT=""
ARG BUILD_TIME=""
ENV APP_VERSION=${APP_VERSION} \
    GIT_COMMIT=${GIT_COMMIT} \
    BUILD_TIME=${BUILD_TIME}

USER vulcan
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=4).status == 200 else 1)"

# X-Forwarded-For/-Proto are trusted only from these addresses (uvicorn reads the variable).
# Set FORWARDED_ALLOW_IPS to your reverse proxy's address, e.g. in .env; never "*" when the
# port is reachable directly, or clients can fake their address in the audit log.
ENV FORWARDED_ALLOW_IPS=127.0.0.1
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers"]
