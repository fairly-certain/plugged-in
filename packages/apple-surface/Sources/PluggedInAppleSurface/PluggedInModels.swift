import Foundation

/// Touch gesture mapping mode forwarded to `plugged_in_core::TouchGestureEngine`.
public enum PluggedInTouchMode: Int32, Sendable, CaseIterable {
    /// 1:1 absolute touch mapping onto the remote display.
    case direct = 0
    /// Relative trackpad-style cursor movement with multi-finger gestures.
    case trackpad = 1
}

/// Seat v2 mutually-pinned dial direction.
public enum PluggedInDialDirection: Int32, Sendable {
    /// Viewer initiates `VO` + `VI` QUIC connections to the host.
    case viewerDialsHost = 0
    /// Viewer binds late-armed mutual-mTLS listeners and host dials the viewer.
    case hostDialsViewer = 1

    public init(slug: String) {
        if slug == "host-dials-viewer" || slug == "host_dials_viewer" {
            self = .hostDialsViewer
        } else {
            self = .viewerDialsHost
        }
    }
}

/// Latest separated 120 Hz `PICR` cursor overlay state (`CursorOwner::PicrOverlay`).
public struct PluggedInCursorSnapshot: Equatable, Sendable {
    public var visible: Bool
    public var normX: Float
    public var normY: Float
    public var shapeKind: UInt16
    public var hotspotX: Float
    public var hotspotY: Float
    public var scale: Float

    public static let hidden = PluggedInCursorSnapshot(
        visible: false,
        normX: 0,
        normY: 0,
        shapeKind: 1,
        hotspotX: 0,
        hotspotY: 0,
        scale: 1
    )

    public init(
        visible: Bool,
        normX: Float,
        normY: Float,
        shapeKind: UInt16,
        hotspotX: Float,
        hotspotY: Float,
        scale: Float
    ) {
        self.visible = visible
        self.normX = normX
        self.normY = normY
        self.shapeKind = shapeKind
        self.hotspotX = hotspotX
        self.hotspotY = hotspotY
        self.scale = scale
    }
}

/// Seat v2 `PINNED_READY` advertisement returned by `PluggedInViewerSession.preparePinnedViewer`.
public struct PinnedReadyAdvertisement: Equatable, Sendable {
    public let role: String
    public let controlNodeId: String
    public let mediaNodeId: String
    public let controlAddr: String
    public let mediaAddr: String
    public let rawJson: String
    public let preparationId: UInt64

    private struct WirePayload: Decodable {
        let role: String
        let control_node_id: String
        let media_node_id: String
        let control_addr: String
        let media_addr: String
    }

    public init?(rawJson: String, preparationId: UInt64 = 0) {
        guard let data = rawJson.data(using: .utf8),
              let wire = try? JSONDecoder().decode(WirePayload.self, from: data)
        else {
            return nil
        }
        self.role = wire.role
        self.controlNodeId = wire.control_node_id
        self.mediaNodeId = wire.media_node_id
        self.controlAddr = wire.control_addr
        self.mediaAddr = wire.media_addr
        self.rawJson = rawJson
        self.preparationId = preparationId
    }
}

/// Live viewer telemetry snapshot decoded from `plugged_in_ffi::ProbeStatsSnapshot` JSON.
public struct PluggedInViewerStats: Codable, Equatable, Sendable {
    public var status: String = "stopped"
    public var fps: Double = 0.0
    public var bitrateMbps: Double = 0.0
    public var decodeMs: Double = 0.0
    public var rttMs: Double = 0.0
    public var framesRendered: UInt64 = 0
    public var zeroCopy: Bool = false
    public var backend: String = "videotoolbox-hevc"
    public var notice: String?
    public var width: UInt32 = 0
    public var height: UInt32 = 0
    public var lastFrameId: UInt32 = 0
    public var surfaceAttached: Bool = false
    public var listenPort: UInt16 = 24940
    public var dialHost: String?
    public var peerAddr: String?
    /// Another device is in control, so what is typed or touched here is being ignored.
    public var controlElsewhere: Bool = false
    public var transport: String?
    public var pinned: Bool = false
    /// Companion carrier tier slug (`direct_lan`, `tailscale_direct`, `iroh_direct`, `iroh_relay`, ...).
    public var carrierTierSlug: String = "unavailable"
    /// Compact carrier tier code (see `PluggedInCarrierTier`).
    public var carrierTierCode: UInt8 = 6
    /// `true` while relayed over HTTPS/TCP and `CappedRecovery`-clamped.
    public var isRelayedLowBandwidth: Bool = false
    /// `"Relayed · Low-Bandwidth"` while relayed.
    public var relayedPill: String?
    /// Stable lowercase viewer audio state slug.
    public var soundState: String = "unavailable"
    /// Stable viewer audio state numeric code (`PluggedInSoundState.rawValue`).
    public var soundStateCode: UInt8 = 7
    /// Stable lowercase quality preset slug.
    public var qualityPreset: String = "auto"
    /// Stable quality preset numeric code (`PluggedInQualityPreset.rawValue`).
    public var qualityPresetCode: UInt8 = 0
    /// Stable lowercase uplink microphone state slug.
    public var micState: String = "unavailable"
    /// Stable uplink microphone state numeric code (`PluggedInMicState.rawValue`).
    public var micStateCode: UInt8 = 4
    /// Stable lowercase uplink camera state slug.
    public var cameraState: String = "unavailable"
    /// Stable uplink camera state numeric code (`PluggedInCameraState.rawValue`).
    public var cameraStateCode: UInt8 = 4
    /// Current uplink camera lens facing (`PluggedInCameraFacing.rawValue`).
    public var cameraFacing: UInt8 = 0

    /// Typed carrier tier.
    public var carrierTier: PluggedInCarrierTier { PluggedInCarrierTier(code: carrierTierCode) }
    /// Typed viewer audio state.
    public var typedSoundState: PluggedInSoundState {
        PluggedInSoundState(code: Int32(soundStateCode))
    }
    /// Typed viewer quality preset.
    public var typedQualityPreset: PluggedInQualityPreset {
        PluggedInQualityPreset(code: Int32(qualityPresetCode))
    }
    /// Typed uplink microphone state.
    public var typedMicState: PluggedInMicState {
        PluggedInMicState(code: Int32(micStateCode))
    }
    /// Typed uplink camera state.
    public var typedCameraState: PluggedInCameraState {
        PluggedInCameraState(code: Int32(cameraStateCode))
    }
    /// Typed uplink camera lens facing.
    public var typedCameraFacing: PluggedInCameraFacing {
        PluggedInCameraFacing(code: Int32(cameraFacing))
    }

    public init() {}

    private enum CodingKeys: String, CodingKey {
        case status
        case fps
        case bitrateMbps = "bitrate_mbps"
        case decodeMs = "decode_ms"
        case rttMs = "rtt_ms"
        case framesRendered = "frames_rendered"
        case zeroCopy = "zero_copy"
        case backend
        case notice
        case width
        case height
        case lastFrameId = "last_frame_id"
        case surfaceAttached = "surface_attached"
        case listenPort = "listen_port"
        case dialHost = "dial_host"
        case peerAddr = "peer_addr"
        case controlElsewhere = "control_elsewhere"
        case transport
        case pinned
        case carrierTierSlug = "carrier_tier_slug"
        case carrierTierCode = "carrier_tier_code"
        case isRelayedLowBandwidth = "is_relayed_low_bandwidth"
        case relayedPill = "relayed_pill"
        case soundState = "sound_state"
        case soundStateCode = "sound_state_code"
        case qualityPreset = "quality_preset"
        case qualityPresetCode = "quality_preset_code"
        case micState = "mic_state"
        case micStateCode = "mic_state_code"
        case cameraState = "camera_state"
        case cameraStateCode = "camera_state_code"
        case cameraFacing = "camera_facing"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        status = try c.decodeIfPresent(String.self, forKey: .status) ?? "stopped"
        fps = try c.decodeIfPresent(Double.self, forKey: .fps) ?? 0.0
        bitrateMbps = try c.decodeIfPresent(Double.self, forKey: .bitrateMbps) ?? 0.0
        decodeMs = try c.decodeIfPresent(Double.self, forKey: .decodeMs) ?? 0.0
        rttMs = try c.decodeIfPresent(Double.self, forKey: .rttMs) ?? 0.0
        framesRendered = try c.decodeIfPresent(UInt64.self, forKey: .framesRendered) ?? 0
        zeroCopy = try c.decodeIfPresent(Bool.self, forKey: .zeroCopy) ?? false
        backend = try c.decodeIfPresent(String.self, forKey: .backend) ?? "videotoolbox-hevc"
        notice = try c.decodeIfPresent(String.self, forKey: .notice)
        width = try c.decodeIfPresent(UInt32.self, forKey: .width) ?? 0
        height = try c.decodeIfPresent(UInt32.self, forKey: .height) ?? 0
        lastFrameId = try c.decodeIfPresent(UInt32.self, forKey: .lastFrameId) ?? 0
        surfaceAttached = try c.decodeIfPresent(Bool.self, forKey: .surfaceAttached) ?? false
        listenPort = try c.decodeIfPresent(UInt16.self, forKey: .listenPort) ?? 24940
        dialHost = try c.decodeIfPresent(String.self, forKey: .dialHost)
        peerAddr = try c.decodeIfPresent(String.self, forKey: .peerAddr)
        controlElsewhere = try c.decodeIfPresent(Bool.self, forKey: .controlElsewhere) ?? false
        transport = try c.decodeIfPresent(String.self, forKey: .transport)
        pinned = try c.decodeIfPresent(Bool.self, forKey: .pinned) ?? false
        carrierTierSlug = try c.decodeIfPresent(String.self, forKey: .carrierTierSlug) ?? "unavailable"
        carrierTierCode = try c.decodeIfPresent(UInt8.self, forKey: .carrierTierCode) ?? 6
        isRelayedLowBandwidth = try c.decodeIfPresent(Bool.self, forKey: .isRelayedLowBandwidth) ?? false
        relayedPill = try c.decodeIfPresent(String.self, forKey: .relayedPill)
        soundState = try c.decodeIfPresent(String.self, forKey: .soundState) ?? "unavailable"
        soundStateCode = try c.decodeIfPresent(UInt8.self, forKey: .soundStateCode) ?? 7
        qualityPreset = try c.decodeIfPresent(String.self, forKey: .qualityPreset) ?? "auto"
        qualityPresetCode = try c.decodeIfPresent(UInt8.self, forKey: .qualityPresetCode) ?? 0
        micState = try c.decodeIfPresent(String.self, forKey: .micState) ?? "unavailable"
        micStateCode = try c.decodeIfPresent(UInt8.self, forKey: .micStateCode) ?? 4
        cameraState = try c.decodeIfPresent(String.self, forKey: .cameraState) ?? "unavailable"
        cameraStateCode = try c.decodeIfPresent(UInt8.self, forKey: .cameraStateCode) ?? 4
        cameraFacing = try c.decodeIfPresent(UInt8.self, forKey: .cameraFacing) ?? 0
    }
}

/// Live quality preset requested by the viewer (`PLUGGED_IN_QUALITY_PRESET_*`).
public enum PluggedInQualityPreset: Int32, Equatable, Sendable, CaseIterable {
    case auto = 0
    case crispText = 1
    case lowLatencyMotion = 2

    public init(code: Int32) {
        self = PluggedInQualityPreset(rawValue: code) ?? .auto
    }

    public var label: String {
        switch self {
        case .auto: return "Auto"
        case .crispText: return "Crisp Text"
        case .lowLatencyMotion: return "Low-Latency Motion"
        }
    }
}

/// Mobile uplink microphone state (`PLUGGED_IN_MIC_STATE_*`).
public enum PluggedInMicState: Int32, Equatable, Sendable {
    case off = 0
    case awaitingHost = 1
    case live = 2
    case muted = 3
    case unavailable = 4
    case captureFailed = 5

    public init(code: Int32) {
        self = PluggedInMicState(rawValue: code) ?? .unavailable
    }
}

/// Mobile uplink camera state (`PLUGGED_IN_CAMERA_STATE_*`).
public enum PluggedInCameraState: Int32, Equatable, Sendable {
    case off = 0
    case awaitingHost = 1
    case live = 2
    case muted = 3
    case unavailable = 4
    case captureFailed = 5

    public init(code: Int32) {
        self = PluggedInCameraState(rawValue: code) ?? .unavailable
    }
}

/// Mobile uplink camera lens facing (`PLUGGED_IN_CAMERA_FACING_*`).
public enum PluggedInCameraFacing: Int32, Equatable, Sendable {
    case front = 0
    case back = 1

    public init(code: Int32) {
        self = PluggedInCameraFacing(rawValue: code) ?? .front
    }
}

/// Viewer audio playback state matching `plugged_in_session::audio::SoundState`.
public enum PluggedInSoundState: Int32, Equatable, Sendable {
    case off = 0
    case waiting = 1
    case receiving = 2
    case muted = 3
    case stopped = 4
    case awaitingHost = 5
    case timedOut = 6
    case unavailable = 7
    case outputFailed = 8
    case captureFailed = 9
    case interrupted = 10

    public init(code: Int32) {
        self = PluggedInSoundState(rawValue: code) ?? .unavailable
    }
}

/// Companion 3-tier carrier classification (`plugged_in_protocol::CarrierTier`), exposing
/// sovereign `iroh` direct vs relayed state next to the canonical 6-state network path.
public enum PluggedInCarrierTier: Equatable, Sendable {
    case directLan
    case tailscaleDirect
    case tailscaleRelay
    case irohDirect
    case irohRelay(cappedRecovery: Bool)
    case idle
    case unavailable

    /// Decode a `CarrierTier::to_code` value (`0x80` flags `CappedRecovery` on `IrohRelay`).
    public init(code: UInt8) {
        switch code & 0x7F {
        case 0: self = .directLan
        case 1: self = .tailscaleDirect
        case 2: self = .tailscaleRelay
        case 3: self = .irohDirect
        case 4: self = .irohRelay(cappedRecovery: code & 0x80 != 0)
        case 5: self = .idle
        default: self = .unavailable
        }
    }

    /// Short HUD label.
    public var label: String {
        switch self {
        case .directLan: return "Direct LAN"
        case .tailscaleDirect: return "Tailscale Direct"
        case .tailscaleRelay: return "Tailscale Relay"
        case .irohDirect: return "Iroh Direct"
        case .irohRelay(true): return "Relayed · Low-Bandwidth"
        case .irohRelay(false): return "Iroh Relay"
        case .idle: return "Idle"
        case .unavailable: return "Unavailable"
        }
    }
}

/// Built-in live stress presets (`plugged_in_protocol::StressPreset`).
public enum PluggedInStressPreset: String, CaseIterable, Sendable, Identifiable {
    /// Force-mask DirectLan -> Tailscale -> IrohDirect -> IrohRelay roaming.
    case pathRoam = "path_roam"
    /// Steady 2 % netem loss + 20 ms burst jitter.
    case netemLoss2Pct = "netem_loss_2pct"
    /// Bitrate 1.5 -> 50 Mbps, 30 <-> 60 <-> 120 Hz, periodic keyframe storm.
    case abrKeyframeSweep = "abr_keyframe_sweep"

    public var id: String { rawValue }

    public var label: String {
        switch self {
        case .pathRoam: return "Path roam"
        case .netemLoss2Pct: return "Netem 2 % loss"
        case .abrKeyframeSweep: return "ABR + keyframe sweep"
        }
    }
}

/// One 10 Hz waterfall sample (`plugged_in_session::WaterfallSnapshot`).
public struct PluggedInWaterfallSample: Codable, Equatable, Sendable {
    public var tsUs: UInt64 = 0
    public var encodeUs: UInt32 = 0
    public var wireRttUs: UInt32 = 0
    public var decodeUs: UInt32 = 0
    public var presentToVsyncUs: UInt32 = 0
    public var totalToVsyncUs: UInt32 = 0
    public var bitrateKbps: UInt32 = 0
    public var fps: Float = 0
    public var droppedFrames: UInt64 = 0
    public var picrCursorHz: Float = 0
    public var relayedLowBandwidth: Bool = false
    public var activeStressStage: String = "idle"

    public init() {}

    private enum CodingKeys: String, CodingKey {
        case tsUs = "ts_us"
        case encodeUs = "encode_us"
        case wireRttUs = "wire_rtt_us"
        case decodeUs = "decode_us"
        case presentToVsyncUs = "present_to_vsync_us"
        case totalToVsyncUs = "total_to_vsync_us"
        case bitrateKbps = "bitrate_kbps"
        case fps
        case droppedFrames = "dropped_frames"
        case picrCursorHz = "picr_cursor_hz"
        case relayedLowBandwidth = "relayed_low_bandwidth"
        case activeStressStage = "active_stress_stage"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        tsUs = try c.decodeIfPresent(UInt64.self, forKey: .tsUs) ?? 0
        encodeUs = try c.decodeIfPresent(UInt32.self, forKey: .encodeUs) ?? 0
        wireRttUs = try c.decodeIfPresent(UInt32.self, forKey: .wireRttUs) ?? 0
        decodeUs = try c.decodeIfPresent(UInt32.self, forKey: .decodeUs) ?? 0
        presentToVsyncUs = try c.decodeIfPresent(UInt32.self, forKey: .presentToVsyncUs) ?? 0
        totalToVsyncUs = try c.decodeIfPresent(UInt32.self, forKey: .totalToVsyncUs) ?? 0
        bitrateKbps = try c.decodeIfPresent(UInt32.self, forKey: .bitrateKbps) ?? 0
        fps = try c.decodeIfPresent(Float.self, forKey: .fps) ?? 0
        droppedFrames = try c.decodeIfPresent(UInt64.self, forKey: .droppedFrames) ?? 0
        picrCursorHz = try c.decodeIfPresent(Float.self, forKey: .picrCursorHz) ?? 0
        relayedLowBandwidth = try c.decodeIfPresent(Bool.self, forKey: .relayedLowBandwidth) ?? false
        activeStressStage = try c.decodeIfPresent(String.self, forKey: .activeStressStage) ?? "idle"
    }
}

/// WAN HUD state decoded from `plugged_in_ios_get_wan_hud_json`.
public struct PluggedInWanHud: Decodable, Equatable, Sendable {
    public struct Stress: Decodable, Equatable, Sendable {
        public var armed: Bool = false
        public var stage: String = "idle"
        public var dropped: UInt64 = 0
        public var delayed: UInt64 = 0
        public var tierSwitches: UInt64 = 0
        public var keyframeRequests: UInt64 = 0

        public init() {}

        private enum CodingKeys: String, CodingKey {
            case armed, stage, dropped, delayed
            case tierSwitches = "tier_switches"
            case keyframeRequests = "keyframe_requests"
        }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            armed = try c.decodeIfPresent(Bool.self, forKey: .armed) ?? false
            stage = try c.decodeIfPresent(String.self, forKey: .stage) ?? "idle"
            dropped = try c.decodeIfPresent(UInt64.self, forKey: .dropped) ?? 0
            delayed = try c.decodeIfPresent(UInt64.self, forKey: .delayed) ?? 0
            tierSwitches = try c.decodeIfPresent(UInt64.self, forKey: .tierSwitches) ?? 0
            keyframeRequests = try c.decodeIfPresent(UInt64.self, forKey: .keyframeRequests) ?? 0
        }
    }

    public var carrierTierSlug: String = "unavailable"
    public var carrierTierCode: UInt8 = 6
    public var isRelayedLowBandwidth: Bool = false
    public var pillLabel: String?
    public var stress = Stress()
    public var waterfall: PluggedInWaterfallSample?

    public var carrierTier: PluggedInCarrierTier { PluggedInCarrierTier(code: carrierTierCode) }

    public init() {}

    private enum CodingKeys: String, CodingKey {
        case carrierTierSlug = "carrier_tier_slug"
        case carrierTierCode = "carrier_tier_code"
        case isRelayedLowBandwidth = "is_relayed_low_bandwidth"
        case pillLabel = "pill_label"
        case stress
        case waterfall
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        carrierTierSlug = try c.decodeIfPresent(String.self, forKey: .carrierTierSlug) ?? "unavailable"
        carrierTierCode = try c.decodeIfPresent(UInt8.self, forKey: .carrierTierCode) ?? 6
        isRelayedLowBandwidth = try c.decodeIfPresent(Bool.self, forKey: .isRelayedLowBandwidth) ?? false
        pillLabel = try c.decodeIfPresent(String.self, forKey: .pillLabel)
        stress = try c.decodeIfPresent(Stress.self, forKey: .stress) ?? Stress()
        waterfall = try c.decodeIfPresent(PluggedInWaterfallSample.self, forKey: .waterfall)
    }
}
