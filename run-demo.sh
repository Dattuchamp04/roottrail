#!/usr/bin/env bash
# Starts the mini-internet and the resolver in this terminal (background); Ctrl+C stops both.
cd "$(dirname "$0")" && ./build.sh || exit 1

# One-time DNSSEC setup: a key per zone, each child's DS written into its
# parent, and the root key saved as the trust anchor the resolver starts from.
if [ ! -f dnssec/root.anchor ]; then
  java -cp out roottrail.ZoneSigner zones dnssec
fi

java -cp out roottrail.MiniInternet zones "$@" & P1=$!
sleep 2
java -cp out roottrail.Resolver & P2=$!
trap "kill $P1 $P2 2>/dev/null" EXIT
echo
echo "  dashboard: http://127.0.0.1:8053/"
echo "  try:       ./dig.sh www.bnmit.in          plain"
echo "             ./dig.sh www.bnmit.in +dnssec  validated (watch the AD flag)"
echo "             ./dig.sh www.bnmit.in +tls     encrypted"
echo
wait
