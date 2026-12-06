//! Cold-path control-plane messages serialized with `postcard` over reliable QUIC streams.

use serde::{Deserialize, Serialize};

use crate::key_state::PressedKeys;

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
        edge_normalized: f32,
    },
    FocusLeave,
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
        let msg = ControlMessage::FocusEnter { edge_normalized: 0.42 };
        let encoded = msg.to_bytes().unwrap();
        assert_eq!(ControlMessage::from_bytes(&encoded).unwrap(), msg);
    }
}
