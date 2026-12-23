#!/bin/sh
set -e
if [ "$(id -u)" = "0" ]; then
  chown -R gardiave /app/data
  exec setpriv --reuid=gardiave --regid=gardiave --clear-groups "$@"
fi
exec "$@"
