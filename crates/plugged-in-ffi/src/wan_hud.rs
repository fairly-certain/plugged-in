//! Viewer-side 3-tier WAN HUD (`CarrierTier`, `Relayed · Low-Bandwidth` pill), live stress
//! controls (`path_roam`, `netem_loss_2pct`, `abr_keyframe_sweep`), 10 Hz waterfall, and the
//! ratchet-compatible flight-recorder bundle export shared by the iOS C ABI and Android JNI.
//!
//! Mobile apps run one viewer at a time, so the HUD state is process-global.

use std::sync::{Arc, Mutex, OnceLock};

use plugged_in_media::now_monotonic_us;
use plugged_in_protocol::{
    CarrierTier, NetworkPath, RELAYED_LOW_BANDWIDTH_LABEL, RelayFallbackPolicy, StressDirective,
    StressPreset, is_https_relayed,
};
use plugged_in_session::{
    FlightBundleInput, StressController, StressSnapshot, TelemetryHub, WaterfallRecorder,
    WaterfallSnapshot, export_flight_recorder_bundle_json,
};
use serde::Serialize;

use crate::{ProbeStatsSnapshot, ViewerSessionBackend};

/// Serializable HUD snapshot (`plugged_in_*_get_wan_hud_json`).
#[derive(Debug, Clone, Serialize)]
pub struct WanHudSnapshot {
    pub carrier_tier: CarrierTier,
    pub carrier_tier_slug: &'static str,
    pub carrier_tier_code: u8,
    pub network_path: NetworkPath,
    pub is_relayed_low_bandwidth: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pill_label: Option<&'static str>,
    pub stress: StressSnapshot,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waterfall: Option<WaterfallSnapshot>,
}

/// Process-global viewer HUD state.
#[derive(Debug)]
pub struct ViewerWanHud {
    stress: Arc<StressController>,
    waterfall: Mutex<WaterfallRecorder>,
    policy: RelayFallbackPolicy,
}

impl Default for ViewerWanHud {
    fn default() -> Self {
        Self {
            stress: StressController::new_shared(),
            waterfall: Mutex::new(WaterfallRecorder::default()),
            policy: RelayFallbackPolicy::CappedRecovery,
        }
    }
}

/// The process-global viewer HUD.
#[must_use]
pub fn global() -> &'static ViewerWanHud {
    static HUD: OnceLock<ViewerWanHud> = OnceLock::new();
    HUD.get_or_init(ViewerWanHud::default)
}

/// `(tier, path)` of a live viewer backend (`Unavailable` for legacy / disconnected).
#[must_use]
pub fn backend_link(backend: Option<&ViewerSessionBackend>) -> (CarrierTier, NetworkPath) {
    match backend {
        Some(ViewerSessionBackend::Pinned { handle, .. }) => {
            (handle.carrier_tier(), handle.network_path())
        }
        _ => (CarrierTier::Unavailable, NetworkPath::Unavailable),
    }
}

impl ViewerWanHud {
    /// Local stress controller mirror (state shown in the HUD / bundle).
    #[must_use]
    pub fn stress(&self) -> &Arc<StressController> {
        &self.stress
    }

    /// `true` when the link is relayed over HTTPS/TCP and `CappedRecovery`-clamped.
    #[must_use]
    pub fn is_relayed_low_bandwidth(&self, tier: CarrierTier, path: &NetworkPath) -> bool {
        self.policy == RelayFallbackPolicy::CappedRecovery && is_https_relayed(tier, path)
    }

    /// Build the HUD snapshot for `(tier, path)`.
    #[must_use]
    pub fn snapshot(&self, tier: CarrierTier, path: NetworkPath) -> WanHudSnapshot {
        let relayed = self.is_relayed_low_bandwidth(tier, &path);
        let tier = tier.with_capped_recovery(relayed);
        WanHudSnapshot {
            carrier_tier: tier,
            carrier_tier_slug: tier.slug(),
            carrier_tier_code: tier.to_code(),
            network_path: path,
            is_relayed_low_bandwidth: relayed,
            pill_label: relayed.then_some(RELAYED_LOW_BANDWIDTH_LABEL),
            stress: self.stress.snapshot(),
            waterfall: self
                .waterfall
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .latest(),
        }
    }

    /// Fill the HUD fields of a stats snapshot and record a 10 Hz waterfall sample from it.
    pub fn decorate(
        &self,
        snapshot: &mut ProbeStatsSnapshot,
        backend: Option<&ViewerSessionBackend>,
    ) {
        let (tier, path) = backend_link(backend);
        let hud = self.snapshot(tier, path);
        snapshot.carrier_tier_slug = hud.carrier_tier_slug;
        snapshot.carrier_tier_code = hud.carrier_tier_code;
        snapshot.is_relayed_low_bandwidth = hud.is_relayed_low_bandwidth;
        snapshot.relayed_pill = hud.pill_label;
        self.record_probe(snapshot, hud.carrier_tier, hud.is_relayed_low_bandwidth);
    }

    /// Record a waterfall sample derived from a viewer stats snapshot (10 Hz gated).
    pub fn record_probe(&self, s: &ProbeStatsSnapshot, tier: CarrierTier, relayed: bool) -> bool {
        let now = now_monotonic_us();
        self.stress.tick(now);
        let decode_us = (s.decode_ms * 1000.0).max(0.0) as u32;
        let rtt_us = (s.rtt_ms * 1000.0).max(0.0) as u32;
        let sample = WaterfallSnapshot {
            ts_us: now,
            encode_us: 0,
            wire_rtt_us: rtt_us,
            decode_us,
            present_to_vsync_us: 0,
            total_to_vsync_us: decode_us.saturating_add(rtt_us / 2),
            bitrate_kbps: (s.bitrate_mbps * 1000.0).max(0.0) as u32,
            fps: s.fps as f32,
            dropped_frames: 0,
            picr_cursor_hz: if s.cursor.is_some() { 120.0 } else { 0.0 },
            carrier_tier: tier,
            relayed_low_bandwidth: relayed,
            active_stress_stage: self.stress.stage(),
        };
        self.waterfall
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(sample)
    }

    /// Start a stress preset: armed locally (HUD stage) and sent to the host as an authorized
    /// `STRS` directive (applied host-side only with `diagnostics_stress`). Returns `false`
    /// for an unknown preset.
    pub fn stress_start(&self, preset: &str, backend: Option<&ViewerSessionBackend>) -> bool {
        let Some(preset) = StressPreset::parse(preset) else {
            return false;
        };
        self.stress.start_preset(preset, now_monotonic_us());
        send_directive(backend, StressDirective::Start { preset });
        true
    }

    /// Stop any stress run locally and on the host.
    pub fn stress_stop(&self, backend: Option<&ViewerSessionBackend>) {
        self.stress.stop();
        send_directive(backend, StressDirective::Stop);
    }

    /// Export the viewer flight-recorder bundle (`SCHEMA.md` compatible JSON).
    #[must_use]
    pub fn export_bundle_json(&self, backend: Option<&ViewerSessionBackend>) -> String {
        let (tier, path) = backend_link(backend);
        let relayed = self.is_relayed_low_bandwidth(tier, &path);
        let events = backend
            .and_then(ViewerSessionBackend::pinned_telemetry)
            .map(|hub: &Arc<TelemetryHub>| {
                hub.flush_and_drain();
                hub.flight_recorder().to_trace_events("mobile_export")
            })
            .unwrap_or_default();
        let waterfall = self
            .waterfall
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .to_vec();
        let ts_unix_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        export_flight_recorder_bundle_json(&FlightBundleInput {
            experiment_id: "mobile-flight-recorder",
            session_id: None,
            role: "viewer",
            dial_direction: "viewer_dials_host",
            network_path: path,
            carrier_tier: tier.with_capped_recovery(relayed),
            waterfall: &waterfall,
            stress: self.stress.snapshot(),
            trace_events: &events,
            stuck_keys: 0,
            ts_unix_s,
        })
    }
}

fn send_directive(backend: Option<&ViewerSessionBackend>, directive: StressDirective) {
    if let Some(ViewerSessionBackend::Pinned { handle, .. }) = backend {
        let _ = handle.send_stress_directive(&directive);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hud_snapshot_shows_relayed_pill_only_on_https_relay() {
        let hud = ViewerWanHud::default();
        let direct = hud.snapshot(CarrierTier::IrohDirect, NetworkPath::DirectLan);
        assert!(!direct.is_relayed_low_bandwidth);
        assert!(direct.pill_label.is_none());
        assert_eq!(direct.carrier_tier_slug, "iroh_direct");

        let relay = hud.snapshot(
            CarrierTier::IrohRelay {
                capped_recovery: false,
            },
            NetworkPath::Idle,
        );
        assert!(relay.is_relayed_low_bandwidth);
        assert_eq!(relay.pill_label, Some("Relayed · Low-Bandwidth"));
        assert_eq!(
            relay.carrier_tier,
            CarrierTier::IrohRelay {
                capped_recovery: true
            }
        );
        let derp = hud.snapshot(
            CarrierTier::TailscaleRelay,
            NetworkPath::TailscaleDerp {
                region: "fra".into(),
            },
        );
        assert!(derp.is_relayed_low_bandwidth);
        let v = serde_json::to_value(&relay).expect("json");
        assert_eq!(v["carrier_tier_slug"], "iroh_relay");
        assert_eq!(v["pill_label"], "Relayed · Low-Bandwidth");
    }

    #[test]
    fn stress_presets_and_bundle_export_without_session() {
        let hud = ViewerWanHud::default();
        assert!(!hud.stress_start("bogus", None));
        assert!(hud.stress_start("path_roam", None));
        assert!(hud.stress().is_armed());
        let mut snap = ProbeStatsSnapshot {
            fps: 30.0,
            bitrate_mbps: 1.2,
            decode_ms: 4.0,
            rtt_ms: 40.0,
            ..ProbeStatsSnapshot::default()
        };
        hud.decorate(&mut snap, None);
        assert_eq!(snap.carrier_tier_slug, "unavailable");
        let json = hud.export_bundle_json(None);
        let v: serde_json::Value = serde_json::from_str(&json).expect("bundle");
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["role"], "viewer");
        assert_eq!(v["stress"]["stage"], "path_roam");
        assert_eq!(v["waterfall"].as_array().map(Vec::len), Some(1));
        hud.stress_stop(None);
        assert!(!hud.stress().is_armed());
        for preset in ["path_roam", "netem_loss_2pct", "abr_keyframe_sweep"] {
            assert!(hud.stress_start(preset, None), "{preset}");
        }
        hud.stress_stop(None);
    }
}
