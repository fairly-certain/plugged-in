//! Single-use post-handshake `MAGIC_BIND` session binding proof (ADR-004 §1, `W1-03`).
//!
//! Immediately after a (mutually pinned) QUIC/TLS 1.3 handshake completes on a screen-session
//! leg, the dialer sends a fixed binding proof datagram:
//!
//! ```text
//! MAGIC_BIND: [b"BIND" (4B) | version (1B = 2) | leg_role (1B: 1=Control, 2=Media)
//!              | sid_len (u16 LE) | session_id UTF-8 | token (32B lowercase hex)]
//! MAGIC_BOK : [b"BOK!" (4B) | leg_role (1B)]
//! Optional VO uni-stream alongside BIND: VideoReady(0, 0, 0, 0, false)
//! ```
//!
//! The listener verifies the exact `session_id`, the `leg_role`, and the 32-byte token in
//! constant time, then atomically consumes the `(session_id, leg_role)` slot of a
//! [`SingleUseBindSlot`]. Replays, duplicate leg roles, cross-wired legs, and any pre-auth
//! datagram that is not a valid `MAGIC_BIND` close the session immediately.
#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fmt;
use std::io::Read as _;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use bytes::Bytes;
use plugged_in_protocol::{
    ControlMessage, SESSION_BINDING_TOKEN_HEX_LEN, is_valid_session_binding_token,
};
use plugged_in_transport::TransportSession;

/// Binding proof datagram magic (dialer → listener).
pub const MAGIC_BIND: [u8; 4] = *b"BIND";
/// Binding acknowledgement datagram magic (listener → dialer).
pub const MAGIC_BOK: [u8; 4] = *b"BOK!";
/// Wire version carried inside every `MAGIC_BIND` frame.
pub const BIND_WIRE_VERSION: u8 = 2;
/// Retransmit cadence for `MAGIC_BIND` until the matching `MAGIC_BOK` arrives.
pub const BIND_RETRANSMIT_INTERVAL: Duration = Duration::from_millis(40);
/// Maximum accepted UTF-8 byte length of a bound `session_id`.
pub const MAX_BIND_SESSION_ID_LEN: usize = 256;

const BIND_HDR_LEN: usize = 4 + 1 + 1 + 2;
const BOK_LEN: usize = 5;

/// Role of one screen-session QUIC leg.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BindLegRole {
    /// `VO` control/input leg (`SessionRole::Input`).
    Control = 1,
    /// `VI` media leg (`SessionRole::Media`).
    Media = 2,
}

impl BindLegRole {
    /// Wire byte for this leg role.
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        self as u8
    }

    /// Parse a wire byte into a leg role.
    #[must_use]
    pub const fn from_wire(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Control),
            2 => Some(Self::Media),
            _ => None,
        }
    }

    /// Stable lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Media => "media",
        }
    }
}

impl fmt::Display for BindLegRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reasons a binding proof is rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindError {
    /// Datagram is not a well-formed `MAGIC_BIND` frame.
    Malformed,
    /// Unsupported `MAGIC_BIND` wire version.
    UnsupportedVersion(u8),
    /// Proof was presented on the wrong leg (cross-wiring attempt).
    WrongLegRole {
        expected: BindLegRole,
        got: BindLegRole,
    },
    /// `session_id` does not match the armed slot.
    SessionMismatch,
    /// Token does not match the armed slot.
    TokenMismatch,
    /// The `(session_id, leg_role)` slot was already consumed.
    Replay(BindLegRole),
    /// Token is not exactly 32 lowercase hex characters.
    InvalidToken,
    /// `session_id` is empty or exceeds [`MAX_BIND_SESSION_ID_LEN`].
    InvalidSessionId,
}

impl fmt::Display for BindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed MAGIC_BIND frame"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported MAGIC_BIND version {v}"),
            Self::WrongLegRole { expected, got } => {
                write!(f, "bind proof for {got} leg presented on {expected} leg")
            }
            Self::SessionMismatch => f.write_str("bind proof session_id mismatch"),
            Self::TokenMismatch => f.write_str("bind proof token mismatch"),
            Self::Replay(role) => write!(f, "bind proof replay on already-consumed {role} leg"),
            Self::InvalidToken => {
                f.write_str("session_binding_token must be 32 lowercase hex characters")
            }
            Self::InvalidSessionId => f.write_str("invalid bind session_id"),
        }
    }
}

impl std::error::Error for BindError {}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Fill `buf` from the OS CSPRNG (`/dev/urandom`, pure safe Rust).
pub(crate) fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("open /dev/urandom failed: {e}"))?;
    f.read_exact(buf)
        .map_err(|e| format!("read /dev/urandom failed: {e}"))
}

/// Generate a fresh single-use `session_binding_token`: 16 CSPRNG bytes encoded as
/// 32 lowercase ASCII hex characters.
pub fn generate_session_binding_token() -> Result<String, String> {
    let mut raw = [0u8; SESSION_BINDING_TOKEN_HEX_LEN / 2];
    fill_os_random(&mut raw)?;
    let token = hex_lower(&raw);
    raw.fill(0);
    std::hint::black_box(&raw);
    Ok(token)
}

/// Constant-time comparison of a 32-byte expected token against `candidate`.
///
/// The length check only reveals the public token length; content comparison folds every
/// byte through XOR with no early return.
fn ct_eq_token(expected: &[u8; SESSION_BINDING_TOKEN_HEX_LEN], candidate: &[u8]) -> bool {
    if candidate.len() != SESSION_BINDING_TOKEN_HEX_LEN {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(candidate.iter()) {
        diff |= std::hint::black_box(a ^ b);
    }
    std::hint::black_box(diff) == 0
}

/// Single-use `(session_id, Control | Media)` binding slot armed with the expected token.
pub struct SingleUseBindSlot {
    session_id: String,
    expected_token: [u8; SESSION_BINDING_TOKEN_HEX_LEN],
    /// Consumed-leg bitmask (`1` = `Control`, `2` = `Media`), shared by every carrier tier
    /// (Tier 1/2 `quinn` `MAGIC_BIND` and Tier 3 `iroh` `SessionGrant`) so a token consumed on
    /// one tier can never be replayed on another.
    consumed: AtomicU8,
}

const fn leg_bit(leg_role: BindLegRole) -> u8 {
    match leg_role {
        BindLegRole::Control => 1,
        BindLegRole::Media => 2,
    }
}

impl fmt::Debug for SingleUseBindSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SingleUseBindSlot")
            .field("session_id", &self.session_id)
            .field("control_consumed", &self.is_consumed(BindLegRole::Control))
            .field("media_consumed", &self.is_consumed(BindLegRole::Media))
            .finish_non_exhaustive()
    }
}

impl Drop for SingleUseBindSlot {
    fn drop(&mut self) {
        self.expected_token.fill(0);
        std::hint::black_box(&self.expected_token);
    }
}

impl SingleUseBindSlot {
    /// Arm a new slot for `session_id` with a 32-lowercase-hex `token`.
    pub fn new(session_id: impl Into<String>, token: &str) -> Result<Self, BindError> {
        let session_id = session_id.into();
        if session_id.is_empty() || session_id.len() > MAX_BIND_SESSION_ID_LEN {
            return Err(BindError::InvalidSessionId);
        }
        if !is_valid_session_binding_token(token) {
            return Err(BindError::InvalidToken);
        }
        let mut expected_token = [0u8; SESSION_BINDING_TOKEN_HEX_LEN];
        expected_token.copy_from_slice(token.as_bytes());
        Ok(Self {
            session_id,
            expected_token,
            consumed: AtomicU8::new(0),
        })
    }

    /// Bound session identifier.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns `true` once the given leg has been successfully bound.
    #[must_use]
    pub fn is_consumed(&self, leg_role: BindLegRole) -> bool {
        self.consumed.load(Ordering::Acquire) & leg_bit(leg_role) != 0
    }

    fn check_proof(&self, session_id: &str, token_ascii: &[u8]) -> Result<(), BindError> {
        // Evaluate both checks unconditionally so rejection timing does not reveal which failed.
        let sid_ok = session_id.as_bytes() == self.session_id.as_bytes();
        let token_ok = ct_eq_token(&self.expected_token, token_ascii);
        if !sid_ok {
            return Err(BindError::SessionMismatch);
        }
        if !token_ok {
            return Err(BindError::TokenMismatch);
        }
        Ok(())
    }

    /// Verify a proof and atomically consume BOTH legs at once (Tier 3 `iroh` dual session).
    ///
    /// Fails with [`BindError::Replay`] if either leg was already consumed on any tier, so a
    /// session can never end up split across tiers (e.g. `VO` on `quinn`, `VI` on `iroh`).
    pub fn verify_and_consume_pair(
        &self,
        session_id: &str,
        token_ascii: &[u8],
    ) -> Result<(), BindError> {
        self.check_proof(session_id, token_ascii)?;
        self.consumed
            .compare_exchange(0, 3, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|cur| {
                BindError::Replay(if cur & 1 != 0 {
                    BindLegRole::Control
                } else {
                    BindLegRole::Media
                })
            })
    }

    /// Verify a proof WITHOUT consuming anything (deferred pair commit). Fails with
    /// [`BindError::Replay`] when any leg was already consumed on any tier.
    pub fn verify_proof(&self, session_id: &str, token_ascii: &[u8]) -> Result<(), BindError> {
        self.check_proof(session_id, token_ascii)?;
        let cur = self.consumed.load(Ordering::Acquire);
        if cur != 0 {
            return Err(BindError::Replay(if cur & 1 != 0 {
                BindLegRole::Control
            } else {
                BindLegRole::Media
            }));
        }
        Ok(())
    }

    /// Atomically commit BOTH legs (`compare_exchange(0, 3)`) after each leg's proof already
    /// passed [`Self::verify_proof`]. Fails with [`BindError::Replay`] when another tier won.
    pub(crate) fn commit_verified_pair(&self) -> Result<(), BindError> {
        self.consumed
            .compare_exchange(0, 3, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|cur| {
                BindError::Replay(if cur & 1 != 0 {
                    BindLegRole::Control
                } else {
                    BindLegRole::Media
                })
            })
    }

    /// Verify a proof and atomically consume the `(session_id, leg_role)` slot.
    ///
    /// Checks the exact `session_id`, compares the token in constant time, and only then
    /// performs a single `compare_exchange(false, true)` on the leg slot so a replayed proof
    /// fails with [`BindError::Replay`].
    pub fn verify_and_consume(
        &self,
        session_id: &str,
        leg_role: BindLegRole,
        token_ascii: &[u8],
    ) -> Result<(), BindError> {
        self.check_proof(session_id, token_ascii)?;
        let bit = leg_bit(leg_role);
        self.consumed
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur & bit == 0).then_some(cur | bit)
            })
            .map(|_| ())
            .map_err(|_| BindError::Replay(leg_role))
    }
}

/// Encode a `MAGIC_BIND` proof frame.
pub fn encode_bind_frame(
    session_id: &str,
    leg_role: BindLegRole,
    token: &str,
) -> Result<Bytes, BindError> {
    if session_id.is_empty() || session_id.len() > MAX_BIND_SESSION_ID_LEN {
        return Err(BindError::InvalidSessionId);
    }
    if !is_valid_session_binding_token(token) {
        return Err(BindError::InvalidToken);
    }
    let sid = session_id.as_bytes();
    let sid_len = u16::try_from(sid.len()).map_err(|_| BindError::InvalidSessionId)?;
    let mut out = Vec::with_capacity(BIND_HDR_LEN + sid.len() + SESSION_BINDING_TOKEN_HEX_LEN);
    out.extend_from_slice(&MAGIC_BIND);
    out.push(BIND_WIRE_VERSION);
    out.push(leg_role.to_wire());
    out.extend_from_slice(&sid_len.to_le_bytes());
    out.extend_from_slice(sid);
    out.extend_from_slice(token.as_bytes());
    Ok(Bytes::from(out))
}

/// Parsed view of a `MAGIC_BIND` frame borrowing from the datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindFrame<'a> {
    pub leg_role: BindLegRole,
    pub session_id: &'a str,
    pub token: &'a [u8],
}

/// Returns `true` when `buf` starts with `MAGIC_BIND`.
#[must_use]
pub fn is_bind_frame(buf: &[u8]) -> bool {
    buf.len() >= 4 && buf[0..4] == MAGIC_BIND
}

/// Decode a `MAGIC_BIND` frame (exact length, strict UTF-8 `session_id`).
pub fn decode_bind_frame(buf: &[u8]) -> Result<BindFrame<'_>, BindError> {
    if buf.len() < BIND_HDR_LEN || buf[0..4] != MAGIC_BIND {
        return Err(BindError::Malformed);
    }
    if buf[4] != BIND_WIRE_VERSION {
        return Err(BindError::UnsupportedVersion(buf[4]));
    }
    let leg_role = BindLegRole::from_wire(buf[5]).ok_or(BindError::Malformed)?;
    let sid_len = usize::from(u16::from_le_bytes([buf[6], buf[7]]));
    if sid_len == 0 || sid_len > MAX_BIND_SESSION_ID_LEN {
        return Err(BindError::Malformed);
    }
    if buf.len() != BIND_HDR_LEN + sid_len + SESSION_BINDING_TOKEN_HEX_LEN {
        return Err(BindError::Malformed);
    }
    let session_id = std::str::from_utf8(&buf[BIND_HDR_LEN..BIND_HDR_LEN + sid_len])
        .map_err(|_| BindError::Malformed)?;
    let token = &buf[BIND_HDR_LEN + sid_len..];
    Ok(BindFrame {
        leg_role,
        session_id,
        token,
    })
}

/// Encode a `MAGIC_BOK` acknowledgement for `leg_role`.
#[must_use]
pub fn encode_bok_frame(leg_role: BindLegRole) -> Bytes {
    let mut out = [0u8; BOK_LEN];
    out[0..4].copy_from_slice(&MAGIC_BOK);
    out[4] = leg_role.to_wire();
    Bytes::copy_from_slice(&out)
}

/// Returns `true` when `buf` is a `MAGIC_BOK` acknowledgement for `leg_role`.
#[must_use]
pub fn is_bok_for(buf: &[u8], leg_role: BindLegRole) -> bool {
    buf.len() == BOK_LEN && buf[0..4] == MAGIC_BOK && buf[4] == leg_role.to_wire()
}

/// Returns `true` when `buf` is any `MAGIC_BOK` acknowledgement.
#[must_use]
pub fn is_bok_frame(buf: &[u8]) -> bool {
    buf.len() == BOK_LEN && buf[0..4] == MAGIC_BOK
}

/// Steady-state helper for an already-bound leg: if `dgram` is a retransmitted `MAGIC_BIND`
/// for `leg_role` (dialer missed our `MAGIC_BOK`), re-acknowledge it. Returns `true` when the
/// datagram was a binding-plane frame (`MAGIC_BIND` / `MAGIC_BOK`) that callers must ignore.
pub(crate) fn absorb_post_bind_datagram<S: TransportSession>(
    session: &S,
    dgram: &[u8],
    leg_role: BindLegRole,
) -> bool {
    if is_bind_frame(dgram) {
        if decode_bind_frame(dgram).is_ok_and(|f| f.leg_role == leg_role) {
            let _ = session.send_raw_datagram(encode_bok_frame(leg_role));
        }
        return true;
    }
    is_bok_frame(dgram)
}

// Every byte of v2 BIND is validated by old listeners. Even a single extra bit
// closes the connection. Carry the optional flag alongside the unchanged proof
// on VO's reliable stream, which old pinned hosts leave unread. Generation zero
// and zero geometry mean the sink is armed before any stream exists.
pub(crate) const BIND_VIEWER_READY: ControlMessage = ControlMessage::VideoReady {
    stream_gen: 0,
    warmed_frame_id: 0,
    width: 0,
    height: 0,
    zero_copy: false,
};

pub(crate) async fn receive_bind_ready(session: &impl TransportSession) {
    if !matches!(session.recv_control().await, Ok(msg) if msg == BIND_VIEWER_READY) {
        // Missing/unknown extensions never release the legacy activity gate.
        std::future::pending::<()>().await;
    }
}

// BOK is unreliable. The host may already have sent the first IDR when
// both copies are lost. Preserve early data until *both* proofs succeed.
#[derive(Default)]
pub(crate) struct EarlyViewerData {
    pub control: VecDeque<Bytes>,
    pub media: VecDeque<Bytes>,
}

impl EarlyViewerData {
    fn push(&mut self, role: BindLegRole, data: Bytes) {
        match role {
            BindLegRole::Control
                if data.starts_with(&crate::MAGIC_VCFG) && self.control.len() < 4 =>
            {
                self.control.push_back(data)
            }
            BindLegRole::Media
                if data.starts_with(&plugged_in_media::VIDEO_SLICE_MAGIC)
                    && self.media.len() < 1024 =>
            {
                self.media.push_back(data)
            }
            _ => {}
        }
    }
}

tokio::task_local! {
    // Scope the opt-in to the pinned viewer's joined dial futures. Generic
    // dialers, host dialers and unrelated sessions never advertise readiness.
    static VIEWER_BIND: std::cell::RefCell<EarlyViewerData>;
}

pub(crate) async fn with_viewer_ready<T>(dial: impl Future<Output = T>) -> (T, EarlyViewerData) {
    VIEWER_BIND
        .scope(Default::default(), async {
            let result = dial.await;
            (result, VIEWER_BIND.with(std::cell::RefCell::take))
        })
        .await
}

/// Dialer side: send `MAGIC_BIND` immediately and retransmit every 40 ms until the matching
/// `MAGIC_BOK` for `leg_role` arrives.
///
/// On timeout, malformed inputs, or disconnect, closes `session` and returns `Err`.
pub async fn send_bind_proof<S: TransportSession>(
    session: &S,
    session_id: &str,
    leg_role: BindLegRole,
    token: &str,
    timeout: Duration,
) -> Result<(), String> {
    let frame = match encode_bind_frame(session_id, leg_role, token) {
        Ok(f) => f,
        Err(e) => {
            session.close();
            return Err(format!("{leg_role} bind proof not sent: {e}"));
        }
    };
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);
    // Send before polling receive, even if a busy peer has already queued data.
    let _ = session.send_raw_datagram(frame.clone());
    let mut viewer_ready = leg_role == BindLegRole::Control && VIEWER_BIND.try_with(|_| ()).is_ok();
    let ready = async { session.send_control(&BIND_VIEWER_READY).await };
    tokio::pin!(ready);
    let mut retransmit = tokio::time::interval_at(
        tokio::time::Instant::now() + BIND_RETRANSMIT_INTERVAL,
        BIND_RETRANSMIT_INTERVAL,
    );
    retransmit.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            () = &mut deadline => {
                session.close();
                return Err(format!("{leg_role} bind proof timed out after {timeout:?}"));
            }
            _ = &mut ready, if viewer_ready => viewer_ready = false,
            _ = retransmit.tick() => {
                if session.is_closed() {
                    return Err(format!("{leg_role} leg closed during bind proof"));
                }
                let _ = session.send_raw_datagram(frame.clone());
            }
            res = session.recv_raw_datagram() => match res {
                Ok(d) if is_bok_for(&d, leg_role) => return Ok(()),
                Ok(d) => {
                    let _ = VIEWER_BIND.try_with(|data| data.borrow_mut().push(leg_role, d));
                }
                Err(e) => {
                    session.close();
                    return Err(format!("{leg_role} leg closed during bind proof: {e}"));
                }
            },
        }
    }
}

/// Listener side: the first datagram on `session` MUST be a valid `MAGIC_BIND` for
/// `expected_leg` matching `slot`'s `session_id` and token (constant-time) on an unconsumed
/// slot. Anything else closes `session` immediately and returns `Err`.
///
/// On success, sends `MAGIC_BOK` twice (loss cover) and returns `Ok(())`.
pub async fn verify_incoming_bind<S: TransportSession>(
    session: &S,
    expected_leg: BindLegRole,
    slot: &SingleUseBindSlot,
    timeout: Duration,
) -> Result<(), String> {
    let first = match tokio::time::timeout(timeout, session.recv_raw_datagram()).await {
        Ok(Ok(d)) => d,
        Ok(Err(e)) => {
            session.close();
            return Err(format!("{expected_leg} leg closed before bind proof: {e}"));
        }
        Err(_) => {
            session.close();
            return Err(format!(
                "{expected_leg} leg sent no bind proof within {timeout:?}"
            ));
        }
    };
    let verdict = decode_bind_frame(&first).and_then(|frame| {
        if frame.leg_role != expected_leg {
            return Err(BindError::WrongLegRole {
                expected: expected_leg,
                got: frame.leg_role,
            });
        }
        slot.verify_and_consume(frame.session_id, frame.leg_role, frame.token)
    });
    match verdict {
        Ok(()) => {
            let bok = encode_bok_frame(expected_leg);
            let _ = session.send_raw_datagram(bok.clone());
            let _ = session.send_raw_datagram(bok);
            Ok(())
        }
        Err(e) => {
            session.close();
            Err(format!("{expected_leg} leg bind rejected: {e}"))
        }
    }
}

/// Listener side, deferred-commit variant of [`verify_incoming_bind`]: the first datagram must
/// be a valid `MAGIC_BIND` for `expected_leg` on an UNCONSUMED `slot`, but nothing is consumed
/// and no `MAGIC_BOK` is sent. The caller commits both legs at once
/// ([`SingleUseBindSlot::commit_verified_pair`]) and then calls [`acknowledge_bind`]; until
/// then the dialer keeps retransmitting `MAGIC_BIND`, which later steady-state loops absorb.
pub(crate) async fn verify_incoming_bind_deferred<S: TransportSession>(
    session: &S,
    expected_leg: BindLegRole,
    slot: &SingleUseBindSlot,
    timeout: Duration,
) -> Result<(), String> {
    let first = match tokio::time::timeout(timeout, session.recv_raw_datagram()).await {
        Ok(Ok(d)) => d,
        Ok(Err(e)) => {
            session.close();
            return Err(format!("{expected_leg} leg closed before bind proof: {e}"));
        }
        Err(_) => {
            session.close();
            return Err(format!(
                "{expected_leg} leg sent no bind proof within {timeout:?}"
            ));
        }
    };
    let verdict = decode_bind_frame(&first).and_then(|frame| {
        if frame.leg_role != expected_leg {
            return Err(BindError::WrongLegRole {
                expected: expected_leg,
                got: frame.leg_role,
            });
        }
        slot.verify_proof(frame.session_id, frame.token)
    });
    verdict.map_err(|e| {
        session.close();
        format!("{expected_leg} leg bind rejected: {e}")
    })
}

/// Send `MAGIC_BOK` for `leg_role` twice (loss cover; the dialer retransmits `MAGIC_BIND`
/// until one arrives and bound legs re-acknowledge late retransmits).
pub(crate) fn acknowledge_bind<S: TransportSession>(session: &S, leg_role: BindLegRole) {
    let bok = encode_bok_frame(leg_role);
    let _ = session.send_raw_datagram(bok.clone());
    let _ = session.send_raw_datagram(bok);
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_transport::{NetProfile, SimSession};

    #[test]
    fn deferred_pair_commit_never_consumes_a_single_leg() {
        let tok = token();
        let slot = SingleUseBindSlot::new(SID, &tok).expect("slot");
        // A half-open `VO` proof verifies but consumes nothing.
        slot.verify_proof(SID, tok.as_bytes()).expect("verify");
        assert!(!slot.is_consumed(BindLegRole::Control));
        assert!(!slot.is_consumed(BindLegRole::Media));
        // Another tier can still take the whole pair.
        slot.verify_and_consume_pair(SID, tok.as_bytes())
            .expect("tier3 pair");
        assert!(matches!(
            slot.verify_proof(SID, tok.as_bytes()),
            Err(BindError::Replay(_))
        ));
        assert!(matches!(
            slot.commit_verified_pair(),
            Err(BindError::Replay(_))
        ));
        assert!(matches!(
            slot.verify_proof(SID, b"0123456789abcdef0123456789abcdeX"),
            Err(BindError::TokenMismatch)
        ));
    }

    const SID: &str = "scr-0123456789abcdef";

    fn token() -> String {
        generate_session_binding_token().expect("csprng token")
    }

    #[test]
    fn generated_tokens_are_valid_unique_lowercase_hex() {
        let a = token();
        let b = token();
        assert!(is_valid_session_binding_token(&a), "token {a}");
        assert!(is_valid_session_binding_token(&b), "token {b}");
        assert_ne!(a, b);
    }

    #[test]
    fn bind_frame_roundtrip_and_strict_decode() {
        let tok = token();
        let frame = encode_bind_frame(SID, BindLegRole::Media, &tok).expect("encode");
        assert_eq!(&frame[0..4], &MAGIC_BIND);
        assert_eq!(frame[4], BIND_WIRE_VERSION);
        assert_eq!(frame[5], 2);
        let parsed = decode_bind_frame(&frame).expect("decode");
        assert_eq!(parsed.leg_role, BindLegRole::Media);
        assert_eq!(parsed.session_id, SID);
        assert_eq!(parsed.token, tok.as_bytes());

        // Truncated / extended / wrong version frames are rejected.
        assert_eq!(
            decode_bind_frame(&frame[..frame.len() - 1]),
            Err(BindError::Malformed)
        );
        let mut extended = frame.to_vec();
        extended.push(0);
        assert_eq!(decode_bind_frame(&extended), Err(BindError::Malformed));
        let mut wrong_ver = frame.to_vec();
        wrong_ver[4] = 1;
        assert_eq!(
            decode_bind_frame(&wrong_ver),
            Err(BindError::UnsupportedVersion(1))
        );
        assert!(encode_bind_frame(SID, BindLegRole::Control, "ABCDEF").is_err());
        assert!(encode_bind_frame("", BindLegRole::Control, &tok).is_err());

        let bok = encode_bok_frame(BindLegRole::Control);
        assert!(is_bok_for(&bok, BindLegRole::Control));
        assert!(!is_bok_for(&bok, BindLegRole::Media));
    }

    #[test]
    fn ready_extension_keeps_v2_exact_and_rejects_bad_flags() {
        let proof = encode_bind_frame(SID, BindLegRole::Control, &token()).unwrap();
        let ready = BIND_VIEWER_READY.to_bytes().unwrap();
        assert_eq!(
            ControlMessage::from_bytes(&ready).unwrap(),
            BIND_VIEWER_READY
        );
        for end in 0..ready.len() {
            assert!(ControlMessage::from_bytes(&ready[..end]).is_err());
        }
        let mut corrupt = proof.to_vec();
        corrupt[5] |= 0x80;
        assert_eq!(decode_bind_frame(&corrupt), Err(BindError::Malformed));
        let mut oversized = proof.to_vec();
        oversized.extend_from_slice(&ready);
        assert_eq!(decode_bind_frame(&oversized), Err(BindError::Malformed));
    }

    #[tokio::test]
    async fn media_before_bok_survives_until_both_proofs_complete() {
        let (dialer, listener) = SimSession::pair(NetProfile::LAN_CLEAN, 123);
        let tok = token();
        let slice = Bytes::from_static(b"PIVD-first-idr");
        let ((result, early), ()) = tokio::join!(
            with_viewer_ready(send_bind_proof(
                &dialer,
                SID,
                BindLegRole::Media,
                &tok,
                Duration::from_secs(2)
            )),
            async {
                let proof = listener.recv_raw_datagram().await.unwrap();
                assert_eq!(
                    proof,
                    encode_bind_frame(SID, BindLegRole::Media, &tok).unwrap()
                );
                listener.send_raw_datagram(slice.clone()).unwrap();
                listener
                    .send_raw_datagram(encode_bok_frame(BindLegRole::Media))
                    .unwrap();
            }
        );
        result.unwrap();
        assert_eq!(early.media.front(), Some(&slice));
        assert!(early.control.is_empty());
    }

    #[test]
    fn slot_consumes_each_leg_exactly_once() {
        let tok = token();
        let slot = SingleUseBindSlot::new(SID, &tok).expect("slot");
        assert!(
            slot.verify_and_consume(SID, BindLegRole::Control, tok.as_bytes())
                .is_ok()
        );
        assert_eq!(
            slot.verify_and_consume(SID, BindLegRole::Control, tok.as_bytes()),
            Err(BindError::Replay(BindLegRole::Control))
        );
        assert!(
            slot.verify_and_consume(SID, BindLegRole::Media, tok.as_bytes())
                .is_ok()
        );
        assert!(slot.is_consumed(BindLegRole::Control));
        assert!(slot.is_consumed(BindLegRole::Media));
        let other = token();
        let fresh = SingleUseBindSlot::new(SID, &tok).expect("slot");
        assert_eq!(
            fresh.verify_and_consume(SID, BindLegRole::Media, other.as_bytes()),
            Err(BindError::TokenMismatch)
        );
        assert_eq!(
            fresh.verify_and_consume("scr-other", BindLegRole::Media, tok.as_bytes()),
            Err(BindError::SessionMismatch)
        );
        assert!(!fresh.is_consumed(BindLegRole::Media));
        assert!(SingleUseBindSlot::new(SID, "0123").is_err());
    }

    async fn run_bind(
        slot: &SingleUseBindSlot,
        expected_leg: BindLegRole,
        sent_sid: &str,
        sent_leg: BindLegRole,
        sent_token: &str,
        seed: u64,
    ) -> (Result<(), String>, Result<(), String>, bool, bool) {
        let (dialer, listener) = SimSession::pair(NetProfile::LAN_CLEAN, seed);
        let (d_res, l_res) = tokio::join!(
            send_bind_proof(
                &dialer,
                sent_sid,
                sent_leg,
                sent_token,
                Duration::from_millis(400)
            ),
            verify_incoming_bind(&listener, expected_leg, slot, Duration::from_millis(400)),
        );
        (d_res, l_res, dialer.is_closed(), listener.is_closed())
    }

    #[tokio::test]
    async fn valid_control_and_media_bind_then_replay_rejected() {
        let tok = token();
        let slot = SingleUseBindSlot::new(SID, &tok).expect("slot");

        let (d, l, _, l_closed) = run_bind(
            &slot,
            BindLegRole::Control,
            SID,
            BindLegRole::Control,
            &tok,
            1,
        )
        .await;
        assert!(d.is_ok(), "control dialer: {d:?}");
        assert!(l.is_ok(), "control listener: {l:?}");
        assert!(!l_closed);

        let (d, l, _, l_closed) =
            run_bind(&slot, BindLegRole::Media, SID, BindLegRole::Media, &tok, 2).await;
        assert!(d.is_ok(), "media dialer: {d:?}");
        assert!(l.is_ok(), "media listener: {l:?}");
        assert!(!l_closed);

        // Second attempt with the same valid token on a fresh connection: replay rejected.
        let (d, l, d_closed, l_closed) =
            run_bind(&slot, BindLegRole::Media, SID, BindLegRole::Media, &tok, 3).await;
        assert!(l.as_ref().is_err_and(|e| e.contains("replay")), "{l:?}");
        assert!(d.is_err());
        assert!(d_closed && l_closed);
    }

    #[tokio::test]
    async fn wrong_leg_token_or_session_is_rejected_and_closed() {
        let tok = token();
        let slot = SingleUseBindSlot::new(SID, &tok).expect("slot");

        // Media proof presented on the control leg (cross-wiring).
        let (_, l, _, l_closed) = run_bind(
            &slot,
            BindLegRole::Control,
            SID,
            BindLegRole::Media,
            &tok,
            4,
        )
        .await;
        assert!(
            l.as_ref()
                .is_err_and(|e| e.contains("presented on control")),
            "{l:?}"
        );
        assert!(l_closed);

        // Wrong token.
        let wrong = token();
        let (_, l, _, l_closed) = run_bind(
            &slot,
            BindLegRole::Control,
            SID,
            BindLegRole::Control,
            &wrong,
            5,
        )
        .await;
        assert!(
            l.as_ref().is_err_and(|e| e.contains("token mismatch")),
            "{l:?}"
        );
        assert!(l_closed);

        // Wrong session id.
        let (_, l, _, l_closed) = run_bind(
            &slot,
            BindLegRole::Control,
            "scr-someone-else",
            BindLegRole::Control,
            &tok,
            6,
        )
        .await;
        assert!(l.as_ref().is_err_and(|e| e.contains("session_id")), "{l:?}");
        assert!(l_closed);

        // None of the rejected attempts consumed the slot.
        assert!(!slot.is_consumed(BindLegRole::Control));
        assert!(!slot.is_consumed(BindLegRole::Media));
    }

    #[tokio::test]
    async fn non_bind_pre_auth_datagram_is_rejected_and_closed() {
        let tok = token();
        let slot = SingleUseBindSlot::new(SID, &tok).expect("slot");
        let (dialer, listener) = SimSession::pair(NetProfile::LAN_CLEAN, 7);
        dialer
            .send_raw_datagram(Bytes::from_static(b"CLKP\0\0\0\0\0\0\0\0"))
            .expect("send pre-auth datagram");
        let res = verify_incoming_bind(
            &listener,
            BindLegRole::Media,
            &slot,
            Duration::from_millis(200),
        )
        .await;
        assert!(
            res.as_ref().is_err_and(|e| e.contains("malformed")),
            "{res:?}"
        );
        assert!(listener.is_closed());
        assert!(!slot.is_consumed(BindLegRole::Media));

        // Silence (no proof at all) also fails closed.
        let (_dialer2, listener2) = SimSession::pair(NetProfile::LAN_CLEAN, 8);
        let res2 = verify_incoming_bind(
            &listener2,
            BindLegRole::Media,
            &slot,
            Duration::from_millis(60),
        )
        .await;
        assert!(res2.is_err());
        assert!(listener2.is_closed());
    }
}
