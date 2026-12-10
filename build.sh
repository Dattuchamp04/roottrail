#!/usr/bin/env bash
cd "$(dirname "$0")" && mkdir -p out
echo "Compiling RootTrail..."
javac -d out src/roottrail/*.java || { echo "BUILD FAILED - is a JDK 17+ installed?"; exit 1; }
cp src/dashboard.html out/ && echo "Build OK."
