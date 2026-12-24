//! Cold-path control-plane messages serialized with `postcard` over reliable QUIC streams.

use serde::{Deserialize, Serialize};

use crate::key_state::PressedKeys;
use crate::portal::PortalRect;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCapabilities {
    pub input_capture: bool,
    pub input_emulate: bool,
    pub screen_capture: bool,
    pub virtual_display: bool,
    pub hevc_444: bool,
    pub clipboard: bool,
    pub biometric_auth: bool,
}

/// Logical display rectangle advertised in [`DisplayTopology`] for unified multi-host
/// trajectory routing and exact seam mapping (without hardcoded screen dimensions).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    /// Scale factor in thousandths (`1000` = 1.0x, `2000` = 2.0x Retina).
    pub scale_milli: u32,
}

/// Logical display topology snapshot exchanged over `+10` ControlChannel on connect and
/// whenever displays reconfigure (`CGDisplayRegisterReconfigurationCallback` / `ZonesChanged`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayTopology {
    pub generation: u32,
    pub displays: Vec<DisplayRect>,
}

impl DisplayTopology {
    /// Returns the `(width, height)` bounding box across all logical displays in this
    /// topology, falling back to `(1920, 1080)` if empty.
    pub fn bounding_size(&self) -> (u32, u32) {
        if self.displays.is_empty() {
            return (1920, 1080);
        }
        let mut min_x = i32::MAX;
        let mut min_y = i32::MAX;
        let mut max_x = i32::MIN;
        let mut max_y = i32::MIN;
        for d in &self.displays {
            min_x = min_x.min(d.x);
            min_y = min_y.min(d.y);
            max_x = max_x.max(d.x.saturating_add(d.width as i32));
            max_y = max_y.max(d.y.saturating_add(d.height as i32));
        }
        (
            max_x.saturating_sub(min_x).max(1) as u32,
            max_y.saturating_sub(min_y).max(1) as u32,
        )
    }
}

/// Closed-loop telemetry snapshot reported by a receiver on request over `+10` ControlChannel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ReceiverTelemetry {
    pub focus_active: bool,
    pub active_epoch: u32,
    pub cursor_x: f64,
    pub cursor_y: f64,
    pub cursor_norm_x: f64,
    pub cursor_norm_y: f64,
    pub injected_events: u64,
    pub mouse_events: u64,
    pub abs_events: u64,
    pub stale_epoch_dropped: u64,
    pub acc_dx: i64,
    pub acc_dy: i64,
    pub held_keys: u32,
    pub held_buttons: u16,
    pub inject_p50_us: u32,
    pub inject_p99_us: u32,
    pub edge_returns: u64,
}

/// Maximum allowed hardware cursor bitmap dimension (`128x128` RGBA = 64 KiB, well inside
/// the 256 KiB `+10` control stream frame limit).
pub const MAX_CURSOR_DIM: u16 = 128;

/// Cached RGBA hardware cursor shape sent over `+10` ControlChannel only when the cursor
/// image changes (positioned at 120 Hz via `PICR` Media datagrams).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorShapeData {
    pub shape_id: u32,
    pub width: u16,
    pub height: u16,
    pub hotspot_x: i16,
    pub hotspot_y: i16,
    /// Scale factor in thousandths (`1000` = 1.0x, `2000` = 2.0x Retina).
    pub scale_milli: u16,
    /// Premultiplied RGBA8888 pixels (`width * height * 4` bytes).
    pub premultiplied_rgba: Vec<u8>,
}

impl CursorShapeData {
    /// Returns `true` when dimensions are within `1..=MAX_CURSOR_DIM`, scale is non-zero,
    /// hotspot lies within cursor bounds, and pixel buffer length matches `width * height * 4`.
    pub fn is_valid(&self) -> bool {
        self.width >= 1
            && self.height >= 1
            && self.width <= MAX_CURSOR_DIM
            && self.height <= MAX_CURSOR_DIM
            && self.scale_milli >= 1
            && self.hotspot_x >= 0
            && self.hotspot_y >= 0
            && (self.hotspot_x as u16) <= self.width
            && (self.hotspot_y as u16) <= self.height
            && self.premultiplied_rgba.len() == (self.width as usize) * (self.height as usize) * 4
    }
}

/// Maximum UTF-8 byte length of a single `TextCommit` chunk on the control plane.
pub const MAX_TEXT_COMMIT_UTF8_BYTES: usize = 512;

/// Explicit display identity, generation, logical dimensions, HiDPI scale, and encoded stream
/// dimensions announced over `+10` ControlChannel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayGeometryData {
    pub display_id: u32,
    pub generation: u32,
    pub logical_w: u16,
    pub logical_h: u16,
    /// Scale factor in thousandths (`1000` = 1.0x, `2000` = 2.0x Retina/HiDPI).
    pub scale_milli: u16,
    pub encoded_w: u16,
    pub encoded_h: u16,
}

impl DisplayGeometryData {
    /// Construct an explicit geometry-invalidation sentinel for `generation`, telling the viewer
    /// to drop any previously advertised display geometry and revert to aspect-ratio fallback.
    #[must_use]
    pub const fn clear(generation: u32) -> Self {
        Self {
            display_id: 0,
            generation,
            logical_w: 0,
            logical_h: 0,
            scale_milli: 0,
            encoded_w: 0,
            encoded_h: 0,
        }
    }

    /// Returns `true` when this descriptor is an explicit geometry-clear sentinel.
    #[must_use]
    pub const fn is_clear(&self) -> bool {
        self.display_id == 0
            && self.logical_w == 0
            && self.logical_h == 0
            && self.scale_milli == 0
            && self.encoded_w == 0
            && self.encoded_h == 0
    }

    /// Returns `true` when logical dimensions, scale factor, and encoded dimensions are non-zero.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.logical_w > 0
            && self.logical_h > 0
            && self.scale_milli > 0
            && self.encoded_w > 0
            && self.encoded_h > 0
    }
}

/// Reliable UTF-8 text-commit chunk sent over `+10` ControlChannel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextCommitData {
    pub seq: u64,
    pub text: String,
}

impl TextCommitData {
    /// Returns `true` when `text` is non-empty, within [`MAX_TEXT_COMMIT_UTF8_BYTES`], and
    /// contains no NUL bytes.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.text.is_empty()
            && self.text.len() <= MAX_TEXT_COMMIT_UTF8_BYTES
            && !self.text.as_bytes().contains(&0)
    }
}

/// Acknowledgement for a received [`TextCommitData`] chunk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextCommitAckData {
    pub seq: u64,
    pub accepted: bool,
}

/// Host input injection capabilities advertised to the viewer over `+10` ControlChannel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputCapabilitiesData {
    pub supports_utf8_text: bool,
}

/// Live quality preset requested by the viewer over the control plane.
///
/// Tuning changes static-frame refinement and encoder speed/quality bias only. ABR congestion
/// cuts and relay caps strictly dominate every preset.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum QualityPreset {
    #[default]
    Auto = 0,
    CrispText = 1,
    LowLatencyMotion = 2,
}

impl QualityPreset {
    /// Convert a compact wire/atomic `u8` tag back into a [`QualityPreset`].
    #[must_use]
    pub const fn from_u8(val: u8) -> Self {
        match val {
            1 => Self::CrispText,
            2 => Self::LowLatencyMotion,
            _ => Self::Auto,
        }
    }
}

/// Receiver-to-sender video feedback driving live ABR (`VirtualAbrV4`) and keyframe/IDR recovery.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoAckData {
    pub stream_gen: u32,
    pub ack_seq: u32,
    pub last_decoded_frame: u32,
    pub last_presented_frame: u32,
    pub frames_fec_recovered: u32,
    pub frames_dropped: u32,
    pub needs_keyframe: bool,
    /// Echoed sender monotonic timestamp (`us`) for local RTT calculation.
    pub echo_probe_us: u64,
    /// Time (`us`) the receiver held the probe before sending this ACK.
    pub receiver_hold_us: u32,
    /// Receiver's measured active stream receive rate in kbps (`0` when idle-skipping).
    pub active_bitrate_kbps: u32,
}

/// Compact, redacted viewer runtime telemetry pushed at 1 Hz over `VO` (`MAGIC_RTEL`) so
/// host-side telemetry logs can correlate sender ABR/QUIC metrics with viewer-side decode,
/// GPU, and display-vsync latencies across multi-hop chains without exposing hostnames, IPs,
/// usernames, or session IDs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewerRuntimeTelemetry {
    pub stream_gen: u32,
    /// Median frame decode latency in microseconds over the reporting window.
    pub decode_p50_us: u32,
    /// 95th-percentile frame decode latency in microseconds over the reporting window.
    pub decode_p95_us: u32,
    /// Median commit-to-compositor-vsync latency in microseconds (`0` when unsupported).
    pub present_to_vsync_p50_us: u32,
    /// 95th-percentile commit-to-compositor-vsync latency in microseconds (`0` when unsupported).
    pub present_to_vsync_p95_us: u32,
    /// Median GPU submit/render latency in microseconds over the reporting window.
    pub gpu_p50_us: u32,
    /// Cumulative viewer frames coalesced/overwritten before render (latest-frame-wins).
    pub overwritten_frames: u32,
    /// Active decoded video frame width in pixels.
    pub width: u16,
    /// Active decoded video frame height in pixels.
    pub height: u16,
    /// Measured viewer presentation rate in tenths of FPS (e.g. `600` = `60.0` fps).
    pub fps_x10: u16,
    /// Whether the viewer presented via a zero-copy GPU surface (`IOSurface`/`AHardwareBuffer`/DMA-BUF).
    pub zero_copy: bool,
    /// Whether the viewer used an NV12/P010 shader renderer.
    pub nv12_renderer: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ControlMessage {
    Hello {
        protocol_version: u16,
        device_name: String,
        capabilities: PeerCapabilities,
    },
    KeyStateSync {
        keys: PressedKeys,
        buttons: u16,
    },
    FocusEnter {
        epoch: u32,
        edge_normalized: f32,
    },
    FocusLeave {
        epoch: u32,
        edge_normalized: f32,
        applied_acc_x: i32,
        applied_acc_y: i32,
    },
    /// Confirms the peer committed `epoch` (stops transition datagram pinning).
    FocusAck {
        epoch: u32,
    },
    /// Advertises actual logical display geometry so the physical seat can route
    /// cursor trajectories across both hosts with 0ms return RTT.
    TopologyUpdate(DisplayTopology),
    ClipboardOffer {
        offer_id: u64,
        mime_type: String,
        size_bytes: u64,
    },
    /// Lazy pull request sent over `+10` ControlChannel only when the peer actually needs
    /// the clipboard payload (which is then streamed on a `-10` bulk QUIC uni-stream).
    ClipboardRequest {
        offer_id: u64,
        mime_type: String,
    },
    LanCandidates {
        addrs: Vec<String>,
    },
    /// Closed-loop test/hill-climbing query requesting receiver state & latency stats.
    TelemetryRequest,
    /// Receiver ground-truth state & latency report for closed-loop oracles.
    TelemetryReport(ReceiverTelemetry),
    // --- Appended in Phase 4.5 (preserve existing Postcard discriminants above) ---
    /// Cached premultiplied RGBA hardware cursor shape (`<= 128x128`).
    CursorShape(CursorShapeData),
    /// Periodic / immediate receiver video feedback for live ABR + IDR recovery.
    VideoAck(VideoAckData),
    /// Sent by receiver once unmeasured frame 0 warm-up has decoded and completed GPU render.
    VideoReady {
        stream_gen: u32,
        warmed_frame_id: u32,
        width: u16,
        height: u16,
        zero_copy: bool,
    },
    /// Stream mode/geometry announcement (including virtual display & cursor separation flags).
    VideoStreamConfig {
        stream_gen: u32,
        width: u16,
        height: u16,
        fps: u16,
        virtual_display: bool,
        cursor_separated: bool,
    },
    // --- Appended in Phase 4A-1 (preserve existing Postcard discriminants above) ---
    /// Viewer-requested live quality preset (`Auto` / `CrispText` / `LowLatencyMotion`).
    /// Never overrides ABR congestion cuts or relay caps.
    SetQualityPreset {
        preset: QualityPreset,
    },
    // --- Appended for multi-monitor display geometry & reliable UTF-8 text commits ---
    /// Explicit active display identity, generation, logical size, HiDPI scale, and encoded size.
    DisplayGeometry(DisplayGeometryData),
    /// Reliable UTF-8 text-commit chunk (re-transmitted until acknowledged).
    TextCommit(TextCommitData),
    /// Acknowledgement for a [`ControlMessage::TextCommit`] chunk.
    TextCommitAck(TextCommitAckData),
    /// Host input-injection capabilities (e.g. reliable UTF-8 text commit support).
    InputCapabilities(InputCapabilitiesData),
    // --- Appended for closed-loop viewer runtime telemetry (preserve existing discriminants) ---
    /// Redacted 1 Hz viewer decode/GPU/vsync telemetry snapshot (`VO`, viewer -> host).
    ViewerRuntimeTelemetry(ViewerRuntimeTelemetry),
    // --- Appended for Phase 3B/3D portal rects (preserve existing discriminants) ---
    /// Portal display region and generation update for direct input bypass routing.
    PortalRect(PortalRect),
}

impl ControlMessage {
    pub fn to_bytes(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_message_postcard_round_trip() {
        let msg = ControlMessage::FocusEnter {
            epoch: 7,
            edge_normalized: 0.42,
        };
        let encoded = msg.to_bytes().unwrap();
        // Variant index 2 (FocusEnter) must remain frozen for wire compatibility.
        assert_eq!(encoded[0], 2);
        assert_eq!(ControlMessage::from_bytes(&encoded).unwrap(), msg);
    }

    #[test]
    fn phase45_control_messages_round_trip_and_validate_cursor() {
        let shape = CursorShapeData {
            shape_id: 9,
            width: 16,
            height: 16,
            hotspot_x: 2,
            hotspot_y: 2,
            scale_milli: 2000,
            premultiplied_rgba: vec![0xFF; 16 * 16 * 4],
        };
        assert!(shape.is_valid());
        let mut oversized = shape.clone();
        oversized.width = MAX_CURSOR_DIM + 1;
        assert!(!oversized.is_valid());
        let mut bad_scale = shape.clone();
        bad_scale.scale_milli = 0;
        assert!(!bad_scale.is_valid());
        let mut bad_hotspot = shape.clone();
        bad_hotspot.hotspot_x = 99;
        assert!(!bad_hotspot.is_valid());

        for msg in [
            ControlMessage::CursorShape(shape),
            ControlMessage::VideoAck(VideoAckData {
                stream_gen: 2,
                ack_seq: 42,
                last_decoded_frame: 120,
                last_presented_frame: 119,
                frames_fec_recovered: 3,
                frames_dropped: 1,
                needs_keyframe: true,
                echo_probe_us: 999_123,
                receiver_hold_us: 140,
                active_bitrate_kbps: 14_500,
            }),
            ControlMessage::VideoReady {
                stream_gen: 2,
                warmed_frame_id: 0,
                width: 1920,
                height: 1080,
                zero_copy: true,
            },
            ControlMessage::VideoStreamConfig {
                stream_gen: 2,
                width: 1920,
                height: 1080,
                fps: 120,
                virtual_display: true,
                cursor_separated: true,
            },
        ] {
            let bytes = msg.to_bytes().unwrap();
            assert_eq!(ControlMessage::from_bytes(&bytes).unwrap(), msg);
        }
    }

    #[test]
    fn phase4a1_set_quality_preset_round_trip_and_discriminant() {
        for (preset, tag) in [
            (QualityPreset::Auto, 0u8),
            (QualityPreset::CrispText, 1u8),
            (QualityPreset::LowLatencyMotion, 2u8),
        ] {
            assert_eq!(preset as u8, tag);
            assert_eq!(QualityPreset::from_u8(tag), preset);
            let msg = ControlMessage::SetQualityPreset { preset };
            let encoded = msg.to_bytes().unwrap();
            // Variant index 15 (appended after VideoStreamConfig = 14).
            assert_eq!(encoded[0], 15);
            assert_eq!(encoded[1], tag);
            assert_eq!(ControlMessage::from_bytes(&encoded).unwrap(), msg);
        }
        assert_eq!(QualityPreset::from_u8(99), QualityPreset::Auto);
    }

    #[test]
    fn display_geometry_and_text_commit_round_trip_and_discriminants() {
        let geom = DisplayGeometryData {
            display_id: 2,
            generation: 5,
            logical_w: 1512,
            logical_h: 982,
            scale_milli: 2000,
            encoded_w: 3024,
            encoded_h: 1964,
        };
        assert!(geom.is_valid());
        let mut invalid_geom = geom;
        invalid_geom.scale_milli = 0;
        assert!(!invalid_geom.is_valid());
        invalid_geom = geom;
        invalid_geom.encoded_w = 0;
        assert!(!invalid_geom.is_valid());

        let commit = TextCommitData {
            seq: 17,
            text: "Micheál 🚀 Zażółć".to_string(),
        };
        assert!(commit.is_valid());
        assert!(
            TextCommitData {
                seq: 18,
                text: "\x08\x7f\n\t".to_string(),
            }
            .is_valid()
        );
        assert!(
            !(TextCommitData {
                seq: 1,
                text: String::new(),
            })
            .is_valid()
        );
        assert!(
            !(TextCommitData {
                seq: 1,
                text: "a\0b".to_string(),
            })
            .is_valid()
        );
        assert!(
            !(TextCommitData {
                seq: 1,
                text: "x".repeat(MAX_TEXT_COMMIT_UTF8_BYTES + 1),
            })
            .is_valid()
        );

        let ack = TextCommitAckData {
            seq: 17,
            accepted: true,
        };
        let caps = InputCapabilitiesData {
            supports_utf8_text: true,
        };

        // Frozen discriminant order appended strictly after SetQualityPreset (15).
        let cases = [
            (16u8, ControlMessage::DisplayGeometry(geom)),
            (17u8, ControlMessage::TextCommit(commit)),
            (18u8, ControlMessage::TextCommitAck(ack)),
            (19u8, ControlMessage::InputCapabilities(caps)),
        ];
        for (expected_tag, msg) in cases {
            let encoded = msg.to_bytes().unwrap();
            assert_eq!(encoded[0], expected_tag);
            assert_eq!(ControlMessage::from_bytes(&encoded).unwrap(), msg);
        }

        // Verify earlier discriminants remain frozen.
        assert_eq!(ControlMessage::TelemetryRequest.to_bytes().unwrap()[0], 9u8);
        assert_eq!(
            ControlMessage::SetQualityPreset {
                preset: QualityPreset::Auto
            }
            .to_bytes()
            .unwrap()[0],
            15u8
        );
    }

    #[test]
    fn display_geometry_clear_sentinel_round_trips() {
        let clear = DisplayGeometryData::clear(7);
        assert!(clear.is_clear());
        assert!(!clear.is_valid());
        assert_eq!(clear.generation, 7);

        let msg = ControlMessage::DisplayGeometry(clear);
        let encoded = msg.to_bytes().unwrap();
        assert_eq!(encoded[0], 16u8);
        assert_eq!(ControlMessage::from_bytes(&encoded).unwrap(), msg);
    }

    #[test]
    fn viewer_runtime_telemetry_round_trips_with_frozen_discriminant() {
        let rtel = ViewerRuntimeTelemetry {
            stream_gen: 3,
            decode_p50_us: 2_310,
            decode_p95_us: 4_120,
            present_to_vsync_p50_us: 8_420,
            present_to_vsync_p95_us: 14_900,
            gpu_p50_us: 450,
            overwritten_frames: 2,
            width: 2160,
            height: 1620,
            fps_x10: 600,
            zero_copy: true,
            nv12_renderer: true,
        };
        let msg = ControlMessage::ViewerRuntimeTelemetry(rtel);
        let encoded = msg.to_bytes().unwrap();
        // Variant index 20 (appended strictly after InputCapabilities = 19).
        assert_eq!(encoded[0], 20u8);
        assert_eq!(ControlMessage::from_bytes(&encoded).unwrap(), msg);
        // Earlier discriminant remains frozen.
        assert_eq!(
            ControlMessage::InputCapabilities(InputCapabilitiesData {
                supports_utf8_text: true,
            })
            .to_bytes()
            .unwrap()[0],
            19u8
        );
    }

    #[test]
    fn portal_rect_control_message_appended_at_discriminant_21() {
        let rtel = ControlMessage::ViewerRuntimeTelemetry(ViewerRuntimeTelemetry::default());
        assert_eq!(rtel.to_bytes().unwrap()[0], 20u8);

        let rect = PortalRect {
            stream_id: 3,
            norm_x: 0.25,
            norm_y: 0.125,
            norm_w: 0.5,
            norm_h: 0.75,
            z_order: 2,
            visible: true,
            generation: 9,
        };
        let msg = ControlMessage::PortalRect(rect);
        let encoded = msg.to_bytes().unwrap();
        // Variant index 21 (appended strictly after ViewerRuntimeTelemetry = 20).
        assert_eq!(encoded[0], 21u8);
        assert_eq!(ControlMessage::from_bytes(&encoded).unwrap(), msg);
    }
}
