#!/bin/sh
# Enrolls once on first boot, then runs the agent in the foreground.
set -eu

: "${ZENSTIER_TOKEN:?ZENSTIER_TOKEN is required}"
: "${ZENSTIER_SERVER:?ZENSTIER_SERVER is required}"

if [ ! -f /etc/zenstier/config.yaml ]; then
  echo "==> enrolling with ${ZENSTIER_SERVER}"
  # The local dev dashboard is plain http; the agent refuses that unless told.
  # ZENSTIER_ENROLL_FLAGS adds more (e.g. --restricted, --server-pin ...).
  case "$ZENSTIER_SERVER" in
    http://*) TRANSPORT="--insecure-http" ;;
    *) TRANSPORT="" ;;
  esac
  # shellcheck disable=SC2086 # flag lists
  zenstier enroll --token "$ZENSTIER_TOKEN" --server "$ZENSTIER_SERVER" --force $TRANSPORT ${ZENSTIER_ENROLL_FLAGS:-}
fi

exec zenstier run --config /etc/zenstier/config.yaml
