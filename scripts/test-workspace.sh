#!/usr/bin/env bash
# The hosted Linux VM has no VA-API render node. Run the four real encoder
# loopbacks on Apple silicon and all other tests (including patchbay) on Linux.
set -euo pipefail

loopbacks=(
  session_e2e::tests::session_e2e_short_synthetic_loopback_passes_scorecard
  session_e2e::tests::session_e2e_pinned_viewer_dials_host_loopback_passes_hover_and_zero_gaps
  session_e2e::tests::session_e2e_pinned_host_dials_viewer_loopback_passes_hover_and_zero_gaps
  session_e2e::tests::pinned_loopback_32mib_bulk_with_hover_to_highlight
)
case "${PI_TEST_GROUP:-all}" in
  linux)
    filters=()
    for test_name in "${loopbacks[@]}"; do filters+=(--skip "$test_name"); done
    cargo test --workspace "$@" -- "${filters[@]}"
    ;;
  video)
    # Fail if a filter stopped matching after a rename.
    cargo test -p plugged-in-bench --bin plugged-in-bench "$@" -- --exact "${loopbacks[@]}" --test-threads=1 |
      tee "$RUNNER_TEMP/loopbacks.log"
    grep -F "test result: ok. ${#loopbacks[@]} passed;" "$RUNNER_TEMP/loopbacks.log"
    ;;
  all) cargo test --workspace "$@" ;;
  *) echo "Unknown PI_TEST_GROUP" >&2; exit 1 ;;
esac
