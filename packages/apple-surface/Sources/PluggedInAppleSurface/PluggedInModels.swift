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

    private struct WirePayload: Decodable {
        let role: String
        let control_node_id: String
        let media_node_id: String
        let control_addr: String
        let media_addr: String
    }

    public init?(rawJson: String) {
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
    public var transport: String?
    public var pinned: Bool = false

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
        case transport
        case pinned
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
        transport = try c.decodeIfPresent(String.self, forKey: .transport)
        pinned = try c.decodeIfPresent(Bool.self, forKey: .pinned) ?? false
    }
}
