#!/usr/bin/env bash
set -euo pipefail
ROOT=/var/home/nurazhar/Solana/nhi-boundary
exec sbcl --script "$ROOT/tests/run.lisp"
