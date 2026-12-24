//! Monomorphized `VO` / `VI` leg transport for the 3-tier media path.
//!
//! - [`LegTransport`]: `Quinn(PeerSession)` (Tier 1 `DirectLan` / Tier 2 `Tailscale`) or
//!   `Iroh(IrohSession)` (Tier 3 sovereign `iroh`, behind the default `iroh-wan` feature).
//! - [`LegSession`]: one leg plus its [`StressController`] hook. Implements
//!   [`TransportSession`] by plain `match` dispatch: no `Box<dyn ...>`, no per-packet heap
//!   allocation, and the stress hook costs one relaxed atomic load when disarmed.
//! - [`LegPair`]: `Quinn { control, media }` or `Iroh(IrohDualSession)`. `VO` and `VI` always
//!   stay on two separate QUIC connections (Invariant #1).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use plugged_in_protocol::{CarrierTier, ControlMessage, InputEvent, NetworkPath};
use plugged_in_transport::{
    BulkTransferStats, PeerSession, PerPathBulkYielder, TransportError, TransportSession,
    TransportStats,
};

use crate::stress::{StressController, masked_network_path};

/// One leg's concrete transport (monomorphized enum, never a trait object).
#[derive(Clone, Debug)]
pub enum LegTransport {
    Quinn(PeerSession),
    #[cfg(feature = "iroh-wan")]
    Iroh(plugged_in_transport_iroh::IrohSession),
}

/// One `VO` or `VI` leg with its stress hook.
#[derive(Clone, Debug)]
pub struct LegSession {
    transport: LegTransport,
    stress: Arc<StressController>,
}

impl From<PeerSession> for LegSession {
    fn from(session: PeerSession) -> Self {
        Self::new(LegTransport::Quinn(session))
    }
}

#[cfg(feature = "iroh-wan")]
impl From<plugged_in_transport_iroh::IrohSession> for LegSession {
    fn from(session: plugged_in_transport_iroh::IrohSession) -> Self {
        Self::new(LegTransport::Iroh(session))
    }
}

macro_rules! dispatch {
    ($self:expr, $s:ident => $body:expr) => {
        match &$self.transport {
            LegTransport::Quinn($s) => $body,
            #[cfg(feature = "iroh-wan")]
            LegTransport::Iroh($s) => $body,
        }
    };
}

impl LegSession {
    pub fn close_with_reason(&self, code: u32, reason: &[u8]) {
        dispatch!(self, s => s.close_with_reason(code, reason));
    }

    #[must_use]
    pub fn close_disposition(&self) -> plugged_in_transport::SessionCloseDisposition {
        dispatch!(self, s => s.close_disposition())
    }

    /// Wrap `transport` with the process-global stress controller.
    #[must_use]
    pub fn new(transport: LegTransport) -> Self {
        Self {
            transport,
            stress: Arc::clone(StressController::global()),
        }
    }

    /// Attach a session-scoped stress controller.
    #[must_use]
    pub fn with_stress(mut self, stress: Arc<StressController>) -> Self {
        self.stress = stress;
        self
    }

    #[must_use]
    pub fn transport(&self) -> &LegTransport {
        &self.transport
    }

    #[must_use]
    pub fn stress(&self) -> &Arc<StressController> {
        &self.stress
    }

    /// Borrow the `quinn` session, if this is a Tier 1/2 leg.
    #[must_use]
    pub fn as_quinn(&self) -> Option<&PeerSession> {
        match &self.transport {
            LegTransport::Quinn(s) => Some(s),
            #[cfg(feature = "iroh-wan")]
            LegTransport::Iroh(_) => None,
        }
    }

    /// `true` for sovereign `iroh` (Tier 3) legs.
    #[must_use]
    pub fn is_iroh(&self) -> bool {
        !matches!(self.transport, LegTransport::Quinn(_))
    }

    /// Unmasked carrier tier of the underlying transport.
    #[must_use]
    pub fn raw_carrier_tier(&self) -> CarrierTier {
        match &self.transport {
            LegTransport::Quinn(s) => CarrierTier::from_network_path(&s.network_path()),
            #[cfg(feature = "iroh-wan")]
            LegTransport::Iroh(s) => s.carrier_tier(),
        }
    }

    /// Live carrier tier (stress path-tier mask applied when armed).
    #[inline]
    #[must_use]
    pub fn carrier_tier(&self) -> CarrierTier {
        if self.stress.is_armed()
            && let Some(masked) = self.stress.masked_tier()
        {
            return masked;
        }
        self.raw_carrier_tier()
    }

    /// Netem gate for one outgoing datagram: `true` = caller sends now, `false` = dropped or
    /// deferred (jitter) by the armed stress controller.
    #[inline]
    fn netem_gate(&self, payload: &Bytes) -> bool {
        if !self.stress.is_armed() {
            return true;
        }
        if self.stress.should_drop() {
            return false;
        }
        if let Some(delay) = self.stress.jitter_delay()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            let this = self.clone();
            let payload = payload.clone();
            rt.spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = this.send_raw_unchecked(payload);
            });
            return false;
        }
        true
    }

    fn send_raw_unchecked(&self, payload: Bytes) -> Result<(), TransportError> {
        dispatch!(self, s => s.send_raw_datagram(payload))
    }

    /// Stream a lazily generated `-10` bulk payload (see
    /// `PeerSession::send_clipboard_bulk_stream_paced`). `iroh` legs materialize the payload
    /// once (bulk path, not the frame hot path) and enforce their own relay policy.
    pub async fn send_clipboard_bulk_stream_paced<F>(
        &self,
        offer_id: u64,
        mime_type: &str,
        total_len: usize,
        yielder: &mut PerPathBulkYielder,
        fill_chunk: F,
    ) -> Result<BulkTransferStats, TransportError>
    where
        F: FnMut(usize, &mut [u8]) + Send,
    {
        match &self.transport {
            LegTransport::Quinn(s) => {
                s.send_clipboard_bulk_stream_paced(
                    offer_id, mime_type, total_len, yielder, fill_chunk,
                )
                .await
            }
            #[cfg(feature = "iroh-wan")]
            LegTransport::Iroh(s) => {
                let mut fill_chunk = fill_chunk;
                let mut buf = vec![0u8; total_len];
                fill_chunk(0, &mut buf);
                s.send_clipboard_bulk_paced(offer_id, mime_type, &buf, yielder)
                    .await
            }
        }
    }

    /// Receive a `-10` bulk payload in `<= 64 KiB` chunks.
    pub async fn recv_clipboard_bulk_chunks<F>(
        &self,
        on_chunk: F,
    ) -> Result<(u64, String, usize), TransportError>
    where
        F: FnMut(&[u8]) -> Result<(), TransportError> + Send,
    {
        match &self.transport {
            LegTransport::Quinn(s) => s.recv_clipboard_bulk_chunks(on_chunk).await,
            #[cfg(feature = "iroh-wan")]
            LegTransport::Iroh(s) => {
                let mut on_chunk = on_chunk;
                let (offer_id, mime, data) = TransportSession::recv_clipboard_bulk(s).await?;
                for chunk in data.chunks(64 * 1024) {
                    on_chunk(chunk)?;
                }
                Ok((offer_id, mime, data.len()))
            }
        }
    }
}

impl TransportSession for LegSession {
    fn remote_addr(&self) -> SocketAddr {
        dispatch!(self, s => s.remote_addr())
    }

    fn rtt(&self) -> Duration {
        dispatch!(self, s => s.rtt())
    }

    fn max_datagram_size(&self) -> Option<usize> {
        dispatch!(self, s => s.max_datagram_size())
    }

    fn datagram_send_buffer_space(&self) -> usize {
        dispatch!(self, s => s.datagram_send_buffer_space())
    }

    fn stats(&self) -> TransportStats {
        let mut stats: TransportStats = dispatch!(self, s => s.stats());
        if self.stress.is_armed()
            && let Some(masked) = self.stress.masked_tier()
        {
            stats.network_path = masked_network_path(masked, stats.network_path);
            stats.carrier_tier = masked;
        } else if !self.is_iroh() {
            stats.carrier_tier = CarrierTier::from_network_path(&stats.network_path);
        }
        stats
    }

    fn network_path(&self) -> NetworkPath {
        let path = dispatch!(self, s => s.network_path());
        if self.stress.is_armed()
            && let Some(masked) = self.stress.masked_tier()
        {
            return masked_network_path(masked, path);
        }
        path
    }

    fn is_relayed(&self) -> bool {
        if self.stress.is_armed()
            && let Some(masked) = self.stress.masked_tier()
        {
            return match masked {
                CarrierTier::DirectLan
                | CarrierTier::TailscaleDirect
                | CarrierTier::Idle
                | CarrierTier::Unavailable => false,
                CarrierTier::TailscaleRelay => true,
                CarrierTier::IrohDirect | CarrierTier::IrohRelay { .. } => {
                    dispatch!(self, s => s.is_relayed())
                }
            };
        }
        dispatch!(self, s => s.is_relayed())
    }

    #[inline]
    fn send_raw_datagram(&self, payload: Bytes) -> Result<(), TransportError> {
        if !self.netem_gate(&payload) {
            return Ok(());
        }
        self.send_raw_unchecked(payload)
    }

    async fn recv_raw_datagram(&self) -> Result<Bytes, TransportError> {
        dispatch!(self, s => s.recv_raw_datagram().await)
    }

    fn send_input_datagram(&self, event: &InputEvent) -> Result<(), TransportError> {
        dispatch!(self, s => s.send_input_datagram(event))
    }

    async fn recv_input_datagram(&self) -> Result<InputEvent, TransportError> {
        dispatch!(self, s => s.recv_input_datagram().await)
    }

    async fn send_control(&self, msg: &ControlMessage) -> Result<(), TransportError> {
        dispatch!(self, s => s.send_control(msg).await)
    }

    async fn recv_control(&self) -> Result<ControlMessage, TransportError> {
        dispatch!(self, s => s.recv_control().await)
    }

    async fn send_clipboard_bulk(
        &self,
        offer_id: u64,
        mime_type: &str,
        data: &[u8],
    ) -> Result<(), TransportError> {
        dispatch!(self, s => {
            TransportSession::send_clipboard_bulk(s, offer_id, mime_type, data).await
        })
    }

    async fn send_clipboard_bulk_paced(
        &self,
        offer_id: u64,
        mime_type: &str,
        data: &[u8],
        yielder: &mut PerPathBulkYielder,
    ) -> Result<BulkTransferStats, TransportError> {
        dispatch!(self, s => {
            TransportSession::send_clipboard_bulk_paced(s, offer_id, mime_type, data, yielder)
                .await
        })
    }

    async fn recv_clipboard_bulk(&self) -> Result<(u64, String, Vec<u8>), TransportError> {
        dispatch!(self, s => TransportSession::recv_clipboard_bulk(s).await)
    }

    fn close(&self) {
        dispatch!(self, s => s.close());
    }

    async fn closed(&self) {
        dispatch!(self, s => s.closed().await);
    }

    fn is_closed(&self) -> bool {
        dispatch!(self, s => s.is_closed())
    }
}

/// Established `VO` + `VI` pair for one screen session, on exactly one tier.
#[derive(Clone, Debug)]
pub enum LegPair {
    /// Tier 1 (`DirectLan`) or Tier 2 (`Tailscale`) `quinn` legs.
    Quinn {
        control: PeerSession,
        media: PeerSession,
    },
    /// Tier 3 sovereign `iroh` dual rig session (`plugged-in-vo/2` + `plugged-in-vi/2`).
    #[cfg(feature = "iroh-wan")]
    Iroh(plugged_in_transport_iroh::IrohDualSession),
}

impl LegPair {
    /// Carrier tier of the `VI` media leg.
    #[must_use]
    pub fn carrier_tier(&self) -> CarrierTier {
        match self {
            Self::Quinn { media, .. } => CarrierTier::from_network_path(&media.network_path()),
            #[cfg(feature = "iroh-wan")]
            Self::Iroh(dual) => dual.carrier_tier(),
        }
    }

    /// `true` for the Tier 3 `iroh` variant.
    #[must_use]
    pub fn is_iroh(&self) -> bool {
        !matches!(self, Self::Quinn { .. })
    }

    /// Split into `(VO control, VI media)` legs sharing `stress`.
    #[must_use]
    pub fn into_legs(self, stress: &Arc<StressController>) -> (LegSession, LegSession) {
        let (control, media): (LegSession, LegSession) = match self {
            Self::Quinn { control, media } => (control.into(), media.into()),
            #[cfg(feature = "iroh-wan")]
            Self::Iroh(dual) => (dual.vo_input.into(), dual.vi_media.into()),
        };
        (
            control.with_stress(Arc::clone(stress)),
            media.with_stress(Arc::clone(stress)),
        )
    }

    /// Close both legs.
    pub fn close(&self) {
        match self {
            Self::Quinn { control, media } => {
                control.close();
                media.close();
            }
            #[cfg(feature = "iroh-wan")]
            Self::Iroh(dual) => dual.close(),
        }
    }
}
