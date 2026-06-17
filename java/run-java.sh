#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
javac -d java/bin java/BitcoinMiningSimulation.java
java -cp java/bin BitcoinMiningSimulation
