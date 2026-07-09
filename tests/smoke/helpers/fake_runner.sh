#!/usr/bin/env bash
# Fake sandbox runner for smoke tests.
# Echoes its arguments to stdout and exits 0.
# Usage: COMET_SANDBOX_RUNNER=bash COMET_SANDBOX_SCRIPT=<this_file> ...
echo "fake_runner: $*"
exit 0
