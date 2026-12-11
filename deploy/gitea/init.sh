#!/bin/sh
# One-shot setup for the local Gitea test instance (docker compose --profile gitea).
# Creates the user vulcan / vulcan-password and an empty repository vulcan/usecases.
set -e
CFG=/data/gitea/conf/app.ini
until [ -f "$CFG" ] && curl -fs http://gitea:3000/api/healthz >/dev/null; do sleep 2; done
su-exec git gitea admin user create --config "$CFG" --username vulcan --password vulcan-password \
  --email vulcan@example.invalid --admin --must-change-password=false 2>/dev/null \
  && echo "created user vulcan" || echo "user vulcan exists"
code=$(curl -s -o /dev/null -w '%{http_code}' -u vulcan:vulcan-password -H 'Content-Type: application/json' \
  -d '{"name":"usecases","private":true,"default_branch":"main","description":"Vulcan UCF use case configurations"}' \
  http://gitea:3000/api/v1/user/repos)
echo "create repository vulcan/usecases: HTTP $code (409 = exists)"
