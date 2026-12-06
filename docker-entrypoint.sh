#!/bin/sh
# Fix ownership of the data volume, then run the command as the unprivileged "app" user (10001).
# Fly.io volumes are mounted owned by root, so this cannot be done at build time.
set -eu

APP_UID=10001
APP_GID=10001
DATA_DIR=/data

if [ "$(id -u)" = "0" ]; then
    mkdir -p "$DATA_DIR"
    chown -R "$APP_UID:$APP_GID" "$DATA_DIR"
    chmod 0750 "$DATA_DIR"
    export HOME=/home/app USER=app LOGNAME=app
    exec setpriv --reuid="$APP_UID" --regid="$APP_GID" --init-groups "$@"
fi

# Already unprivileged (e.g. `docker run --user 10001`): run as-is.
exec "$@"
