#!/usr/bin/env bash
# Cargo invokes this runner for every native test and benchmark. Only the
# patchbay harness needs a kernel with the netem and tbf queue disciplines.
set -euo pipefail
case "${1##*/}" in
  patchbay_roam-*)
    printf -v command '%q ' "$@"
    exec vng -r "${LAB_KERNEL:?missing Ubuntu lab kernel}" --cpus 4 -m 4G --exec "$command"
    ;;
  *) exec "$@" ;;
esac
