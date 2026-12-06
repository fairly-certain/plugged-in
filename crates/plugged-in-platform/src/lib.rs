//! OS-specific platform adapters (`unsafe` isolated here with documented safety invariants).

pub mod net_qos;

pub use net_qos::{BufferProfile, GrantedBuffers, TrafficClass, apply_udp_qos, tune_udp_buffers};
