#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
go run ./go/bitcoin_mining_simulation.go
