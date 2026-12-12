#!/bin/sh
# Bring up the whole system in one container: sign the zones, start the
# seven authoritative servers, then the resolver in the foreground so the
# container's lifetime follows it.
set -e

if [ ! -f dnssec/root.anchor ]; then
  echo "generating DNSSEC keys (first run only)..."
  java -cp out roottrail.ZoneSigner zones dnssec
fi

java -cp out roottrail.MiniInternet zones &
MINI=$!
sleep 2

# bind to every interface so the resolver is reachable from outside the
# container, not only from inside it
exec java -cp out roottrail.Resolver --bind=0.0.0.0 --port=1053 \
     --dashboard=8053 --dot=8853 --doh=8443 "$@"
