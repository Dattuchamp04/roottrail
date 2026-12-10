#!/usr/bin/env bash
# Starts the mini-internet and the resolver in this terminal (background); Ctrl+C stops both.
cd "$(dirname "$0")" && ./build.sh || exit 1
java -cp out roottrail.MiniInternet zones "$@" & P1=$!
sleep 2
java -cp out roottrail.Resolver & P2=$!
trap "kill $P1 $P2 2>/dev/null" EXIT
echo; echo "  dashboard: http://127.0.0.1:8053/   try: ./dig.sh www.bnmit.in"; echo
wait
