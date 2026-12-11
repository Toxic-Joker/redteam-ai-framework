#!/bin/sh
# Started as root (the image's default USER, implicitly): needed to chown
# ./reports and ./db, which docker-compose.yml bind-mounts from the host -
# a bind mount replaces whatever ownership the image set at build time, so
# this has to happen at container start, not build time. gosu then drops
# to the unprivileged "app" user before exec'ing the real process; no
# application code ever runs as root (docs/HISTORY.md, section 27).
set -e

# Only the mount roots need their ownership fixed so the app user (uid
# 1000) can write into the bind-mounted ./reports and ./db. A recursive
# chown re-visited every archived report and DB file on every single
# container start, work that grows without bound as reports accumulate
# (audit perf 6). Files the app itself writes are already app-owned; a
# non-recursive chown of the two roots is enough for normal operation. If
# a volume reused from an older image still holds root-owned descendants,
# run once:  docker compose run --rm --user root framework \
#            chown -R app:app /app/reports /app/db
chown app:app /app/reports /app/db

exec gosu app "$@"
