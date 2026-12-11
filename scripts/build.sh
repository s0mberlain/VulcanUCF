#!/usr/bin/env sh
# Build the image from this checkout with its version baked in, so the app can show which
# commit runs and compare it with the newest release.
#
#   scripts/build.sh              # docker compose build
#   scripts/build.sh up -d        # any other docker compose command, e.g. build and start
set -eu
cd "$(dirname "$0")/.."

APP_VERSION="$(git describe --tags --match '[vV][0-9]*' --always --dirty 2>/dev/null || true)"
GIT_COMMIT="$(git rev-parse HEAD 2>/dev/null || true)"
BUILD_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
export APP_VERSION GIT_COMMIT BUILD_TIME
echo "Building version ${APP_VERSION:-unknown} (${GIT_COMMIT:-no git})"

if [ "$#" -eq 0 ]; then
  set -- build
elif [ "$1" = "up" ]; then
  set -- "$@" --build
fi
exec docker compose "$@"
