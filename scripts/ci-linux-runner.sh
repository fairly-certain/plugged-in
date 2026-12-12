#!/usr/bin/env bash
# Cargo invokes this runner for every native test and benchmark. Only the
# patchbay harness needs a kernel with the netem and tbf queue disciplines.
set -euo pipefail
case "${1##*/}" in
  patchbay_roam-*)
    # virtme encodes --exec on the kernel command line. The workspace's
    # libtest filters alone exceed its limit. Keep argv on the shared mount.
    launcher=$(mktemp "$(dirname "$1")/run-patchbay.XXXXXXXX")
    trap 'rm -f "$launcher"' EXIT
    { printf 'exec '; printf '%q ' "$@"; } > "$launcher"
    printf -v command 'bash %q' "$launcher"
    timeout --kill-after=15s 3m vng -r "${LAB_KERNEL:?missing Ubuntu lab kernel}" --cpus 4 -m 4G --exec "$command"
    ;;
  *) exec "$@" ;;
esac
