#!/usr/bin/env bash
# The hosted Linux VM has no VA-API render node. Run the real encoder
# loopbacks on Apple silicon and the frozen-source VA-API test on a Linux GPU.
set -euo pipefail

# Debug builds of the seat negotiation future exceed libtest's 2 MiB stack.
export RUST_MIN_STACK="${RUST_MIN_STACK:-16777216}"

# Override with CARGO_CMD=mbx (or CARGO=mbx) in CI; defaults to stock cargo locally.
CARGO_CMD="${CARGO_CMD:-${CARGO:-cargo}}"

fast=0
forwarded_args=()
for arg in "$@"; do
  if [[ "$arg" == "--fast" ]]; then
    fast=1
  else
    forwarded_args+=("$arg")
  fi
done
set -- "${forwarded_args[@]+"${forwarded_args[@]}"}"

# --fast only excludes the wgpu-backed bench crate and prefers nextest when available.
# PI_TEST_GROUP exclusions and forwarded cargo arguments still apply.
use_nextest=0
if [[ "$fast" == "1" ]] && "$CARGO_CMD" nextest --version >/dev/null 2>&1; then
  use_nextest=1
fi

loopbacks=(
  session_e2e::tests::session_e2e_short_synthetic_loopback_passes_scorecard
  session_e2e::tests::session_e2e_pinned_viewer_dials_host_loopback_passes_hover_and_zero_gaps
  session_e2e::tests::session_e2e_pinned_host_dials_viewer_loopback_passes_hover_and_zero_gaps
  session_e2e::tests::pinned_loopback_32mib_bulk_with_hover_to_highlight
)
seat_video=(
  tests::acceptance1_unique_host_pixels_e2e_viewer_dials_host
  tests::acceptance1_unique_host_pixels_e2e_host_dials_viewer
  tests::acceptance2_two_concurrent_sessions_cannot_cross_wire
  tests::acceptance3_view_only_hard_refuses_piin_injection
  tests::acceptance4_stop_screen_session_revokes_media_and_releases_keys
  tests::w3_03_pinned_screen_session_survives_wake_and_network_change_burst
  tests::several_devices_view_one_seat_and_leave_independently
  tests::only_the_device_in_use_controls_the_seat
)
session_video=(
  pinned::tests::pinned_bulk_workload_is_cancelled_by_host_shutdown
  pinned::tests::cursor_picr::pinned_single_cursor_owner_embedded_fallback_enforces_no_double_cursor
  pinned::tests::cursor_picr::pinned_vo_picr_delivers_dynamic_shape_hotspot_visibility_and_scale_while_stationary
  pinned::tests::pinned_view_only_hard_refuses_piin_and_never_uses_injector
  pinned::tests::cursor_picr::pinned_vo_picr_rotated_secondary_display_retina_hotspot_accuracy
  pinned::tests::power_teardown::host_system_will_sleep_tears_down_in_strict_four_step_order
  pinned::tests::pinned_host_dials_viewer_late_armed_dual_channel_and_viewer_shutdown_releases_keys
  pinned::tests::pinned_viewer_dials_host_dual_channel_interactive_with_happy_eyeballs
  pinned::tests::power_teardown::traced_shutdown_releases_input_before_bounded_media_drain
  pinned::tests::power_teardown::untraced_shutdown_never_sleeps_for_media_drain
  pinned::tests::power_teardown::viewer_system_will_sleep_releases_input_then_display_then_acks
  pinned::tests::pinned_bulk_workload_streams_concurrently_with_video_and_verifies_digest
  pinned::tests::rebind_and_scope::pinned_session_recovers_from_wake_and_interface_flap_burst_within_250ms
  tests::negotiated_video_mode_clamps_odd_4k120_to_receiver_1080p60_over_loopback
  runtime::tests::screen_share_handle_recovers_from_wake_and_network_burst_within_250ms
  tests::screen_share_session_synthetic_loopback_delivers_frames_and_input
  tests::viewer_dials_host_with_null_decoder_factory_works_over_loopback
)
recovery_video=(
  capped_recovery_clamps_relayed_media_and_lifts_after_5s_direct_hold
  stress_netem_tier_switches_leave_zero_stuck_keys_and_export_bundle
)
tier_video=(pinned_viewer_streams_over_tier3_iroh_only_grant)

# Each invocation selects one test binary. Require every named test to have run.
run_video() {
  local expected=$1
  shift
  "$CARGO_CMD" test "$@" --test-threads=1 | tee "$RUNNER_TEMP/video.log"
  grep -F "test result: ok. $expected passed;" "$RUNNER_TEMP/video.log"
}

case "${PI_TEST_GROUP:-all}" in
  linux)
    filters=()
    # This test renders custom NV12 frames via the Linux-only benchmark hook.
    # Keep it in the Linux suite wherever a render device is present.
    if [[ ! -e /dev/dri/renderD128 ]]; then
      echo "Skipping relay_lift_refreshes_an_unchanged_source: no /dev/dri/renderD128 (requires Linux VA-API)." >&2
      filters+=(--skip relay_lift_refreshes_an_unchanged_source)
    fi
    for test_name in "${loopbacks[@]}" "${seat_video[@]}" "${session_video[@]}" "${recovery_video[@]}" "${tier_video[@]}"; do filters+=(--skip "$test_name"); done
    if [[ "$fast" == "1" ]]; then
      if [[ "$use_nextest" == "1" ]]; then
        "$CARGO_CMD" nextest run --workspace --exclude plugged-in-bench --no-tests=fail "$@" "${filters[@]}"
      else
        "$CARGO_CMD" test --workspace --exclude plugged-in-bench "$@" -- "${filters[@]}"
      fi
    else
      "$CARGO_CMD" test --workspace "$@" -- "${filters[@]}"
    fi
    ;;
  video)
    run_video "${#loopbacks[@]}" -p plugged-in-bench --bin plugged-in-bench "$@" -- --exact "${loopbacks[@]}"
    run_video "${#seat_video[@]}" -p plugged-in-seat --lib "$@" -- --exact "${seat_video[@]}"
    run_video "${#session_video[@]}" -p plugged-in-session --lib "$@" -- --exact "${session_video[@]}"
    run_video "${#recovery_video[@]}" -p plugged-in-session --test wave6_capped_recovery_stress "$@" -- --exact "${recovery_video[@]}"
    run_video "${#tier_video[@]}" -p plugged-in-session --test wave6_three_tier "$@" -- --exact "${tier_video[@]}"
    ;;
  all)
    if [[ "$fast" == "1" ]]; then
      if [[ "$use_nextest" == "1" ]]; then
        "$CARGO_CMD" nextest run --workspace --exclude plugged-in-bench --no-tests=fail "$@"
      else
        "$CARGO_CMD" test --workspace --exclude plugged-in-bench "$@"
      fi
    else
      "$CARGO_CMD" test --workspace "$@"
    fi
    ;;
  *) echo "Unknown PI_TEST_GROUP" >&2; exit 1 ;;
esac
