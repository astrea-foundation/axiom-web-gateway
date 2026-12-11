#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p out
cd verifier
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o ../out/axiom-gateway-verify ./cmd/native
