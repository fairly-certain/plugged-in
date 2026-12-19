//! Dedicated low-priority bidirectional `PIFS` v1 stream channel for Rung 1 file
//! transfers and Rung 2 lazy virtual-filesystem RPCs.
//!
//! Each channel opens with [`PIFS_STREAM_MAGIC`] + [`PIFS_VERSION`] (5 bytes) and runs
//! at QUIC stream priority [`PIFS_STREAM_PRIORITY`] (`-10`) so `+10` control messages and
//! unreliable real-time input datagrams always preempt bulk file traffic.
//!
//! Both halves are wrapped in [`ResetOnDropSend`] / [`StopOnDropRecv`], so dropping an
//! unfinished transfer resets the stream with [`BULK_POLICY_CANCEL_CODE`] instead of
//! draining queued bytes over a relay.

use plugged_in_protocol::{
    PIFS_HEADER_LEN, PIFS_LENGTH_PREFIX_LEN, PIFS_MAX_FRAME_BYTES, PifsCodecError, PifsMessage,
    decode_pifs_payload, decode_pifs_stream_header, encode_pifs_frame, encode_pifs_stream_header,
};
use quinn::{Connection, ReadExactError, RecvStream, SendStream, VarInt};

use crate::bulk::{BULK_POLICY_CANCEL_CODE, ResetOnDropSend, StopOnDropRecv};
use crate::quic::{StreamReadFailure, TransportError};

/// QUIC stream priority assigned to `PIFS` bulk channels (matches clipboard bulk `-10`,
/// strictly below `+10` control streams).
pub const PIFS_STREAM_PRIORITY: i32 = -10;

fn map_codec_err(err: PifsCodecError) -> TransportError {
    TransportError::Config(err.to_string())
}

fn map_pifs_read_error(err: quinn::ReadError) -> TransportError {
    match err {
        quinn::ReadError::ConnectionLost(e) => TransportError::from_connection_error(e),
        other => TransportError::from_bulk_read_exact_error(ReadExactError::ReadError(other)),
    }
}

impl TransportError {
    /// Returns `true` when this error reflects a terminal QUIC connection close or loss,
    /// as opposed to a per-stream header, framing, reset, or policy-cancel failure.
    #[must_use]
    pub fn is_connection_closed(&self) -> bool {
        matches!(self, Self::Connection(_))
    }
}

/// Write half of a split [`PifsChannel`].
pub struct PifsSender {
    send: ResetOnDropSend,
}

impl PifsSender {
    /// Encode and send a single length-prefixed [`PifsMessage`] frame.
    pub async fn send(&mut self, msg: &PifsMessage) -> Result<(), TransportError> {
        let frame = encode_pifs_frame(msg).map_err(map_codec_err)?;
        self.send
            .stream()
            .write_all(&frame)
            .await
            .map_err(TransportError::from_bulk_write_error)
    }

    /// Gracefully finish the send half at a frame boundary and disarm the reset-on-drop guard.
    pub fn finish(&mut self) -> Result<(), TransportError> {
        self.send
            .stream()
            .finish()
            .map_err(|e| TransportError::Config(e.to_string()))?;
        self.send.complete();
        Ok(())
    }

    /// Immediately reset the send half with [`BULK_POLICY_CANCEL_CODE`] (retryable policy cancel).
    pub fn cancel(&mut self) {
        let _ = self
            .send
            .stream()
            .reset(VarInt::from_u32(BULK_POLICY_CANCEL_CODE));
        self.send.complete();
    }
}

/// Read half of a split [`PifsChannel`].
pub struct PifsReceiver {
    recv: StopOnDropRecv,
    header_buf: [u8; PIFS_LENGTH_PREFIX_LEN],
    header_filled: usize,
    payload_buf: Vec<u8>,
    payload_target: usize,
    payload_filled: usize,
}

impl PifsReceiver {
    fn new(recv: RecvStream) -> Self {
        Self {
            recv: StopOnDropRecv::new(recv),
            header_buf: [0u8; PIFS_LENGTH_PREFIX_LEN],
            header_filled: 0,
            payload_buf: Vec::with_capacity(1024),
            payload_target: 0,
            payload_filled: 0,
        }
    }

    /// Read the next framed [`PifsMessage`], returning `Ok(None)` on clean EOF at a frame
    /// boundary.
    ///
    /// **Cancel-safe:** partial header and payload progress is retained inside `self`, so
    /// cancelling this future inside `tokio::select!` mid-frame preserves every byte already
    /// read from the QUIC stream and resumes seamlessly on the next call.
    pub async fn recv(&mut self) -> Result<Option<PifsMessage>, TransportError> {
        while self.header_filled < PIFS_LENGTH_PREFIX_LEN {
            match self
                .recv
                .stream()
                .read(&mut self.header_buf[self.header_filled..])
                .await
                .map_err(map_pifs_read_error)?
            {
                Some(0) => continue,
                Some(n) => self.header_filled += n,
                None => {
                    if self.header_filled == 0 && self.payload_target == 0 {
                        self.recv.complete();
                        return Ok(None);
                    }
                    return Err(TransportError::Read(StreamReadFailure::new(format!(
                        "PIFS frame length prefix truncated ({}/{PIFS_LENGTH_PREFIX_LEN} bytes)",
                        self.header_filled
                    ))));
                }
            }
        }

        if self.payload_target == 0 {
            let len = u32::from_le_bytes(self.header_buf) as usize;
            if len == 0 {
                self.header_filled = 0;
                let _ = decode_pifs_payload(&[]).map_err(map_codec_err)?;
            }
            if len > PIFS_MAX_FRAME_BYTES {
                self.header_filled = 0;
                return Err(map_codec_err(PifsCodecError::FrameTooLarge {
                    len,
                    max: PIFS_MAX_FRAME_BYTES,
                }));
            }
            if self.payload_buf.len() < len {
                self.payload_buf.resize(len, 0);
            }
            self.payload_target = len;
            self.payload_filled = 0;
        }

        while self.payload_filled < self.payload_target {
            match self
                .recv
                .stream()
                .read(&mut self.payload_buf[self.payload_filled..self.payload_target])
                .await
                .map_err(map_pifs_read_error)?
            {
                Some(0) => continue,
                Some(n) => self.payload_filled += n,
                None => {
                    return Err(TransportError::Read(StreamReadFailure::new(format!(
                        "PIFS frame payload truncated ({}/{} bytes)",
                        self.payload_filled, self.payload_target
                    ))));
                }
            }
        }

        let target = self.payload_target;
        self.header_filled = 0;
        self.payload_target = 0;
        self.payload_filled = 0;
        let msg = decode_pifs_payload(&self.payload_buf[..target]).map_err(map_codec_err)?;
        Ok(Some(msg))
    }

    /// Drain the sender's graceful FIN at a frame boundary and disarm [`StopOnDropRecv`]
    /// so dropping this receiver does not emit a `STOP_SENDING` racing the FIN.
    ///
    /// Returns an error if a partial frame is already buffered or unexpected trailing bytes arrive.
    pub async fn drain_clean_eof(&mut self) -> Result<(), TransportError> {
        if self.header_filled != 0 || self.payload_filled != 0 || self.payload_target != 0 {
            return Err(TransportError::Config(
                "cannot drain PIFS EOF with a partial frame buffered".into(),
            ));
        }
        let mut trailing = [0u8; 1];
        match self
            .recv
            .stream()
            .read(&mut trailing)
            .await
            .map_err(map_pifs_read_error)?
        {
            None => {
                self.recv.complete();
                Ok(())
            }
            Some(_) => Err(TransportError::Config(
                "PIFS stream carries unexpected trailing bytes past expected EOF".into(),
            )),
        }
    }

    /// Immediately stop the receive half with [`BULK_POLICY_CANCEL_CODE`] (retryable policy cancel).
    pub fn cancel(&mut self) {
        let _ = self
            .recv
            .stream()
            .stop(VarInt::from_u32(BULK_POLICY_CANCEL_CODE));
        self.recv.complete();
    }
}

/// Full-duplex, low-priority (`-10`) framed bidirectional `PIFS` v1 channel over QUIC.
pub struct PifsChannel {
    send: PifsSender,
    recv: PifsReceiver,
}

impl PifsChannel {
    fn from_parts(send: SendStream, recv: RecvStream) -> Self {
        Self {
            send: PifsSender {
                send: ResetOnDropSend::new(send),
            },
            recv: PifsReceiver::new(recv),
        }
    }

    pub(crate) async fn open(conn: &Connection) -> Result<Self, TransportError> {
        let (send, recv) = conn
            .open_bi()
            .await
            .map_err(TransportError::from_connection_error)?;
        let _ = send.set_priority(PIFS_STREAM_PRIORITY);
        let mut guard = ResetOnDropSend::new(send);
        let header = encode_pifs_stream_header();
        guard
            .stream()
            .write_all(&header)
            .await
            .map_err(TransportError::from_bulk_write_error)?;
        // Ownership transfers back into `PifsSender`'s own `ResetOnDropSend`.
        Ok(Self {
            send: PifsSender { send: guard },
            recv: PifsReceiver::new(recv),
        })
    }

    /// Accept a peer-opened `PIFS` v1 bi-stream and validate its opening header.
    ///
    /// Callers running an accept loop should check [`TransportError::is_connection_closed`]
    /// to distinguish terminal connection termination from per-stream header/reset errors.
    pub(crate) async fn accept(conn: &Connection) -> Result<Self, TransportError> {
        let (send, recv) = conn
            .accept_bi()
            .await
            .map_err(TransportError::from_connection_error)?;
        let _ = send.set_priority(PIFS_STREAM_PRIORITY);
        let mut chan = Self::from_parts(send, recv);
        let mut header = [0u8; PIFS_HEADER_LEN];
        chan.recv
            .recv
            .stream()
            .read_exact(&mut header)
            .await
            .map_err(|err| match err {
                ReadExactError::FinishedEarly(n) => TransportError::Read(StreamReadFailure::new(
                    format!("PIFS header truncated ({n}/{PIFS_HEADER_LEN} bytes)"),
                )),
                ReadExactError::ReadError(e) => map_pifs_read_error(e),
            })?;
        let _version = decode_pifs_stream_header(&header).map_err(map_codec_err)?;
        Ok(chan)
    }

    /// Split into independent send and receive halves for concurrent full-duplex RPCs.
    pub fn split(self) -> (PifsSender, PifsReceiver) {
        (self.send, self.recv)
    }

    /// Encode and send a single framed [`PifsMessage`].
    pub async fn send(&mut self, msg: &PifsMessage) -> Result<(), TransportError> {
        self.send.send(msg).await
    }

    /// Receive the next framed [`PifsMessage`], or `Ok(None)` on clean EOF.
    pub async fn recv(&mut self) -> Result<Option<PifsMessage>, TransportError> {
        self.recv.recv().await
    }

    /// Gracefully finish the send half at a frame boundary.
    pub fn finish_send(&mut self) -> Result<(), TransportError> {
        self.send.finish()
    }

    /// Cancel both directions immediately with [`BULK_POLICY_CANCEL_CODE`].
    pub fn cancel(&mut self) {
        self.send.cancel();
        self.recv.cancel();
    }
}

/// Generic `AsyncWrite` helper for `PIFS` v1 stream opening header (kept `pub(crate)` so
/// `tokio` types never appear in `plugged-in-transport`'s public API).
#[cfg(test)]
pub(crate) async fn write_pifs_header<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
) -> Result<(), TransportError> {
    use tokio::io::AsyncWriteExt;
    writer.write_all(&encode_pifs_stream_header()).await?;
    writer.flush().await?;
    Ok(())
}

/// Generic `AsyncRead` helper for `PIFS` v1 stream opening header.
#[cfg(test)]
pub(crate) async fn read_pifs_header<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<u8, TransportError> {
    use tokio::io::AsyncReadExt;
    let mut header = [0u8; PIFS_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    decode_pifs_stream_header(&header).map_err(map_codec_err)
}

/// Generic `AsyncWrite` helper for a length-prefixed `PIFS` frame.
#[cfg(test)]
pub(crate) async fn write_pifs_frame<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &PifsMessage,
) -> Result<(), TransportError> {
    use tokio::io::AsyncWriteExt;
    let frame = encode_pifs_frame(msg).map_err(map_codec_err)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Generic `AsyncRead` helper for a length-prefixed `PIFS` frame (`Ok(None)` on clean EOF).
#[cfg(test)]
pub(crate) async fn read_pifs_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<Option<PifsMessage>, TransportError> {
    use tokio::io::AsyncReadExt;
    let mut len_buf = [0u8; PIFS_LENGTH_PREFIX_LEN];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(TransportError::Io(err)),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > PIFS_MAX_FRAME_BYTES {
        return Err(map_codec_err(PifsCodecError::FrameTooLarge {
            len,
            max: PIFS_MAX_FRAME_BYTES,
        }));
    }
    buf.resize(len, 0);
    reader.read_exact(&mut buf[..len]).await?;
    decode_pifs_payload(&buf[..len])
        .map(Some)
        .map_err(map_codec_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::{PathKind, QuicPeer};
    use plugged_in_protocol::{
        ControlMessage, DropOrigin, DropTargetHint, FileAccept, FileChunk, FileComplete,
        FileEntryMeta, FileOffer, FileReject, FileRejectReason, FsReadRangeReq, FsReadRangeResp,
        InputEvent, InputKind, PIFS_MAX_CHUNK_BYTES, TransferMode, evaluate_file_transfer_policy,
    };

    #[tokio::test]
    async fn duplex_pifs_codec_round_trips_and_rejects_oversized_frame() {
        let (mut tx, mut rx) = tokio::io::duplex(64 * 1024);
        let offer = PifsMessage::FileOffer(FileOffer {
            transfer_id: 1,
            origin: DropOrigin::CanvasDrop,
            target: Some(DropTargetHint {
                x_norm: 1000,
                y_norm: 2000,
            }),
            entries: vec![FileEntryMeta {
                handle: 10,
                name: "archive.tar".to_owned(),
                rel_path: "dir/archive.tar".to_owned(),
                size_bytes: 128,
                is_dir: false,
                mtime_unix_s: 1_766_180_000,
                mime_hint: Some("application/x-tar".to_owned()),
            }],
            lazy_supported: true,
        });

        let expected = offer.clone();
        let writer = tokio::spawn(async move {
            write_pifs_header(&mut tx).await.unwrap();
            write_pifs_frame(&mut tx, &offer).await.unwrap();
        });

        assert_eq!(read_pifs_header(&mut rx).await.unwrap(), 1);
        let mut buf = Vec::new();
        assert_eq!(
            read_pifs_frame(&mut rx, &mut buf).await.unwrap(),
            Some(expected)
        );
        assert_eq!(read_pifs_frame(&mut rx, &mut buf).await.unwrap(), None);
        writer.await.unwrap();

        // Oversized frame header must fail without allocating.
        let (mut tx2, mut rx2) = tokio::io::duplex(16);
        let bad_len = ((PIFS_MAX_FRAME_BYTES as u32) + 10).to_le_bytes();
        tokio::io::AsyncWriteExt::write_all(&mut tx2, &bad_len)
            .await
            .unwrap();
        drop(tx2);
        let err = read_pifs_frame(&mut rx2, &mut buf).await.unwrap_err();
        assert!(
            err.to_string().contains("exceeds limit"),
            "unexpected err: {err}"
        );
    }

    #[tokio::test]
    async fn quic_loopback_pifs_concurrent_with_control_and_input() {
        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let addr = server.local_addr().unwrap();
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();

        let total_chunks = 4usize;
        let chunk_len = PIFS_MAX_CHUNK_BYTES;

        let (client_eof_tx, client_eof_rx) = tokio::sync::oneshot::channel();
        let server_task = tokio::spawn(async move {
            let session = server.accept().await.unwrap().unwrap();
            let pifs = session.accept_pifs_channel().await.unwrap();
            let (mut pifs_tx, mut pifs_rx) = pifs.split();

            // Receive offer and verify policy admission.
            let offer = match pifs_rx.recv().await.unwrap().unwrap() {
                PifsMessage::FileOffer(o) => o,
                other => panic!("expected FileOffer, got {other:?}"),
            };
            let total = offer.total_bytes().unwrap();
            evaluate_file_transfer_policy(true, false, total, 10 * 1024 * 1024).unwrap();
            pifs_tx
                .send(&PifsMessage::FileAccept(FileAccept {
                    transfer_id: offer.transfer_id,
                    mode: TransferMode::EagerStream,
                    max_bytes_per_sec: 0,
                }))
                .await
                .unwrap();

            // Receive all Rung 1 bulk chunks and FileComplete.
            let mut received = 0usize;
            while let Some(msg) = pifs_rx.recv().await.unwrap() {
                match msg {
                    PifsMessage::FileChunk(chunk) => {
                        assert_eq!(chunk.data.len(), chunk_len);
                        assert_eq!(chunk.offset, received as u64);
                        assert!(chunk.data.iter().all(|&b| b == 0x5A));
                        received += chunk.data.len();
                    }
                    PifsMessage::FileComplete(done) => {
                        assert_eq!(done.total_bytes, received as u64);
                        break;
                    }
                    PifsMessage::FsReadRangeReq(req) => {
                        pifs_tx
                            .send(&PifsMessage::FsReadRangeResp(FsReadRangeResp {
                                req_id: req.req_id,
                                offset: req.offset,
                                data: vec![0xE1; req.len as usize],
                                eof: true,
                            }))
                            .await
                            .unwrap();
                    }
                    other => panic!("unexpected PIFS msg: {other:?}"),
                }
            }
            assert_eq!(received, total_chunks * chunk_len);

            // Serve one Rung 2 lazy range RPC after Rung 1 finishes on the same stream.
            match pifs_rx.recv().await.unwrap().unwrap() {
                PifsMessage::FsReadRangeReq(req) => {
                    pifs_tx
                        .send(&PifsMessage::FsReadRangeResp(FsReadRangeResp {
                            req_id: req.req_id,
                            offset: req.offset,
                            data: vec![0xE1; req.len as usize],
                            eof: true,
                        }))
                        .await
                        .unwrap();
                }
                other => panic!("expected FsReadRangeReq, got {other:?}"),
            }
            assert!(pifs_rx.recv().await.unwrap().is_none());
            pifs_tx.finish().unwrap();

            // Confirm concurrent +10 control and unreliable input datagram arrived intact.
            let ctrl = session.recv_control().await.unwrap();
            let ev = session.recv_input_datagram().await.unwrap();
            // Keep connection alive until client observes stream FIN.
            client_eof_rx.await.unwrap();
            (ctrl, ev)
        });

        let session = client.connect(addr, PathKind::DirectLan).await.unwrap();
        let (mut pifs_tx, mut pifs_rx) = session.open_pifs_channel().await.unwrap().split();

        let ctrl_msg = ControlMessage::FocusAck { epoch: 42 };
        let input_ev = InputEvent::new(3, 123_456, InputKind::Ping, 0, 5, -9);

        // Send offer first.
        pifs_tx
            .send(&PifsMessage::FileOffer(FileOffer {
                transfer_id: 9,
                origin: DropOrigin::EdgeDrag,
                target: Some(DropTargetHint::from_normalized_f32(0.25, 0.75)),
                entries: vec![FileEntryMeta {
                    handle: 7,
                    name: "video.bin".to_owned(),
                    rel_path: "video.bin".to_owned(),
                    size_bytes: (total_chunks * chunk_len) as u64,
                    is_dir: false,
                    mtime_unix_s: 1_766_180_000,
                    mime_hint: Some("application/octet-stream".to_owned()),
                }],
                lazy_supported: true,
            }))
            .await
            .unwrap();

        match pifs_rx.recv().await.unwrap().unwrap() {
            PifsMessage::FileAccept(acc) => {
                assert_eq!(acc.transfer_id, 9);
                assert_eq!(acc.mode, TransferMode::EagerStream);
            }
            other => panic!("expected FileAccept, got {other:?}"),
        }

        // Send +10 control and input datagram right in the middle of 1 MiB of bulk chunks.
        let payload = vec![0x5A; chunk_len];
        for i in 0..total_chunks {
            if i == 1 {
                session.send_control(&ctrl_msg).await.unwrap();
                session.send_input_datagram(&input_ev).unwrap();
            }
            pifs_tx
                .send(&PifsMessage::FileChunk(FileChunk {
                    transfer_id: 9,
                    handle: 7,
                    offset: (i * chunk_len) as u64,
                    data: payload.clone(),
                    eof: i + 1 == total_chunks,
                }))
                .await
                .unwrap();
        }
        pifs_tx
            .send(&PifsMessage::FileComplete(FileComplete {
                transfer_id: 9,
                handle: 7,
                total_bytes: (total_chunks * chunk_len) as u64,
                blake3_hex: None,
            }))
            .await
            .unwrap();

        // Issue a Rung 2 lazy range read over the same PIFS bi-stream.
        pifs_tx
            .send(&PifsMessage::FsReadRangeReq(FsReadRangeReq {
                req_id: 55,
                handle: 7,
                offset: 0,
                len: 4096,
            }))
            .await
            .unwrap();
        match pifs_rx.recv().await.unwrap().unwrap() {
            PifsMessage::FsReadRangeResp(resp) => {
                assert_eq!(resp.req_id, 55);
                assert_eq!(resp.data.len(), 4096);
                assert!(resp.eof);
            }
            other => panic!("expected FsReadRangeResp, got {other:?}"),
        }
        pifs_tx.finish().unwrap();
        assert!(pifs_rx.recv().await.unwrap().is_none());
        client_eof_tx.send(()).unwrap();

        let (got_ctrl, got_ev) = server_task.await.unwrap();
        assert_eq!(got_ctrl, ctrl_msg);
        assert_eq!(got_ev, input_ev);
    }

    #[tokio::test]
    async fn quic_loopback_pifs_drop_triggers_policy_cancel() {
        let server = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let addr = server.local_addr().unwrap();
        let client = QuicPeer::bind("127.0.0.1:0".parse().unwrap(), PathKind::DirectLan).unwrap();
        let (reject_seen_tx, reject_seen_rx) = tokio::sync::oneshot::channel();
        let (cancel_seen_tx, cancel_seen_rx) = tokio::sync::oneshot::channel();

        let server_task = tokio::spawn(async move {
            let session = server.accept().await.unwrap().unwrap();
            let mut pifs = session.accept_pifs_channel().await.unwrap();
            let _ = pifs.recv().await.unwrap().unwrap();
            pifs.send(&PifsMessage::FileReject(FileReject {
                transfer_id: 1,
                reason: FileRejectReason::HardNoRelay,
            }))
            .await
            .unwrap();
            // Wait until client read FileReject, then drop abruptly without finish() so
            // ResetOnDropSend triggers BULK_POLICY_CANCEL_CODE. Keep connection alive until
            // client observes the stream reset.
            reject_seen_rx.await.unwrap();
            drop(pifs);
            cancel_seen_rx.await.unwrap();
            drop(session);
        });

        let session = client.connect(addr, PathKind::DirectLan).await.unwrap();
        let mut pifs = session.open_pifs_channel().await.unwrap();
        pifs.send(&PifsMessage::FileOffer(FileOffer {
            transfer_id: 1,
            origin: DropOrigin::FileClipboard,
            target: None,
            entries: vec![FileEntryMeta {
                handle: 1,
                name: "secret.pdf".to_owned(),
                rel_path: "secret.pdf".to_owned(),
                size_bytes: 1024,
                is_dir: false,
                mtime_unix_s: 0,
                mime_hint: None,
            }],
            lazy_supported: false,
        }))
        .await
        .unwrap();

        let reject = pifs.recv().await.unwrap().unwrap();
        assert_eq!(
            reject,
            PifsMessage::FileReject(FileReject {
                transfer_id: 1,
                reason: FileRejectReason::HardNoRelay,
            })
        );
        reject_seen_tx.send(()).unwrap();
        let after = pifs.recv().await;
        assert!(
            matches!(after, Err(TransportError::BulkCancelled)),
            "expected BulkCancelled on abrupt drop, got {after:?}"
        );
        cancel_seen_tx.send(()).unwrap();
        server_task.await.unwrap();
    }

    #[derive(Debug)]
    struct TestAcceptAnyRpk(std::sync::Arc<rustls::crypto::CryptoProvider>);

    impl rustls::client::danger::ServerCertVerifier for TestAcceptAnyRpk {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("TLS 1.2 disabled".into()))
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature_with_raw_key(
                message,
                &rustls::pki_types::SubjectPublicKeyInfoDer::from(cert.as_ref()),
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }

        fn requires_raw_public_keys(&self) -> bool {
            true
        }
    }

    impl rustls::server::danger::ClientCertVerifier for TestAcceptAnyRpk {
        fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
            &[]
        }

        fn verify_client_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
            Ok(rustls::server::danger::ClientCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("TLS 1.2 disabled".into()))
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature_with_raw_key(
                message,
                &rustls::pki_types::SubjectPublicKeyInfoDer::from(cert.as_ref()),
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }

        fn requires_raw_public_keys(&self) -> bool {
            true
        }
    }

    async fn raw_quinn_pair() -> (quinn::Connection, quinn::Connection) {
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let srv_id = crate::identity::DeviceIdentity::generate_ml_dsa_65().unwrap();
        let cli_id = crate::identity::DeviceIdentity::generate_ml_dsa_65().unwrap();

        let mut srv_tls =
            rustls::ServerConfig::builder_with_provider(std::sync::Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_client_cert_verifier(std::sync::Arc::new(TestAcceptAnyRpk(
                    std::sync::Arc::clone(&provider),
                )))
                .with_cert_resolver(std::sync::Arc::new(
                    rustls::server::AlwaysResolvesServerRawPublicKeys::new(
                        srv_id.certified_key(&provider).unwrap(),
                    ),
                ));
        srv_tls.alpn_protocols = vec![b"pifs-test".to_vec()];

        let mut cli_tls =
            rustls::ClientConfig::builder_with_provider(std::sync::Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(std::sync::Arc::new(TestAcceptAnyRpk(
                    std::sync::Arc::clone(&provider),
                )))
                .with_client_cert_resolver(std::sync::Arc::new(
                    rustls::client::AlwaysResolvesClientRawPublicKeys::new(
                        cli_id.certified_key(&provider).unwrap(),
                    ),
                ));
        cli_tls.alpn_protocols = vec![b"pifs-test".to_vec()];

        let srv_cfg = quinn::ServerConfig::with_crypto(std::sync::Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls).unwrap(),
        ));
        let cli_cfg = quinn::ClientConfig::new(std::sync::Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(cli_tls).unwrap(),
        ));

        let srv_ep = quinn::Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = srv_ep.local_addr().unwrap();
        let mut cli_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        cli_ep.set_default_client_config(cli_cfg);

        let srv_fut = async move { srv_ep.accept().await.unwrap().await.unwrap() };
        let cli_fut = async move { cli_ep.connect(addr, "localhost").unwrap().await.unwrap() };
        tokio::join!(srv_fut, cli_fut)
    }

    #[tokio::test]
    async fn accept_pifs_separates_bad_header_from_connection_closed() {
        let (srv_conn, cli_conn) = raw_quinn_pair().await;
        let (step1_tx, step1_rx) = tokio::sync::oneshot::channel();
        let (step2_tx, step2_rx) = tokio::sync::oneshot::channel();

        let server_task = tokio::spawn(async move {
            // 1. Bogus magic header -> per-stream error (NOT connection closed).
            let err1 = match PifsChannel::accept(&srv_conn).await {
                Ok(_) => panic!("expected bad magic header error"),
                Err(e) => e,
            };
            assert!(
                !err1.is_connection_closed(),
                "bad PIFS header must be per-stream error, got {err1:?}"
            );
            step1_tx.send(()).unwrap();

            // 2. Truncated header -> per-stream error (NOT connection closed).
            let err2 = match PifsChannel::accept(&srv_conn).await {
                Ok(_) => panic!("expected truncated header error"),
                Err(e) => e,
            };
            assert!(
                !err2.is_connection_closed(),
                "truncated PIFS header must be per-stream error, got {err2:?}"
            );
            step2_tx.send(()).unwrap();

            // 3. Valid stream on the same connection still succeeds.
            let mut chan = PifsChannel::accept(&srv_conn).await.unwrap();
            let got = chan.recv().await.unwrap().unwrap();
            assert_eq!(
                got,
                PifsMessage::FileReject(FileReject {
                    transfer_id: 7,
                    reason: FileRejectReason::HardNoRelay,
                })
            );
            chan.recv().await.unwrap();
            chan.finish_send().unwrap();

            // 4. Connection close -> is_connection_closed() == true.
            let close_err = match PifsChannel::accept(&srv_conn).await {
                Ok(_) => panic!("expected connection closed error"),
                Err(e) => e,
            };
            assert!(
                close_err.is_connection_closed(),
                "connection close must set is_connection_closed(), got {close_err:?}"
            );
        });

        // Stream 1: bogus header.
        let (mut bad_tx, _bad_rx) = cli_conn.open_bi().await.unwrap();
        bad_tx.write_all(b"NOPE!").await.unwrap();
        bad_tx.finish().unwrap();
        step1_rx.await.unwrap();

        // Stream 2: truncated header.
        let (mut trunc_tx, _trunc_rx) = cli_conn.open_bi().await.unwrap();
        trunc_tx.write_all(b"PI").await.unwrap();
        trunc_tx.finish().unwrap();
        step2_rx.await.unwrap();

        // Stream 3: valid PIFS stream.
        let mut good = PifsChannel::open(&cli_conn).await.unwrap();
        good.send(&PifsMessage::FileReject(FileReject {
            transfer_id: 7,
            reason: FileRejectReason::HardNoRelay,
        }))
        .await
        .unwrap();
        good.finish_send().unwrap();
        assert!(good.recv().await.unwrap().is_none());

        // Close connection.
        cli_conn.close(VarInt::from_u32(0), b"done");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn pifs_receiver_recv_is_cancel_safe_mid_header_and_mid_payload() {
        let (srv_conn, cli_conn) = raw_quinn_pair().await;
        let payload: Vec<u8> = (0usize..16_384)
            .map(|i| (i.wrapping_mul(37) & 0xFF) as u8)
            .collect();
        let msg = PifsMessage::FileChunk(FileChunk {
            transfer_id: 42,
            handle: 9,
            offset: 1024,
            data: payload,
            eof: true,
        });
        let expected = msg.clone();
        let wire = encode_pifs_frame(&msg).unwrap();
        let (hdr_gate_tx, hdr_gate_rx) = tokio::sync::oneshot::channel();
        let (body_gate_tx, body_gate_rx) = tokio::sync::oneshot::channel();

        let client_task = tokio::spawn(async move {
            let (mut tx, _rx) = cli_conn.open_bi().await.unwrap();
            tx.write_all(&encode_pifs_stream_header()).await.unwrap();
            // Send first 2 bytes of the 4-byte length prefix.
            tx.write_all(&wire[..2]).await.unwrap();
            hdr_gate_rx.await.unwrap();
            // Send remaining 2 bytes of header + first 1000 bytes of payload.
            tx.write_all(&wire[2..1004]).await.unwrap();
            body_gate_rx.await.unwrap();
            // Send rest of payload and finish cleanly.
            tx.write_all(&wire[1004..]).await.unwrap();
            tx.finish().unwrap();
            cli_conn.closed().await;
        });

        let chan = PifsChannel::accept(&srv_conn).await.unwrap();
        let (_tx, mut rx) = chan.split();

        // Cancel mid-header via tokio::select!.
        tokio::select! {
            res = rx.recv() => panic!("recv should have stalled mid-header, got {res:?}"),
            () = tokio::time::sleep(std::time::Duration::from_millis(25)) => {}
        }
        assert_eq!(rx.header_filled, 2, "must preserve 2 partial header bytes");
        hdr_gate_tx.send(()).unwrap();

        // Cancel mid-payload via tokio::select!.
        tokio::select! {
            res = rx.recv() => panic!("recv should have stalled mid-payload, got {res:?}"),
            () = tokio::time::sleep(std::time::Duration::from_millis(25)) => {}
        }
        assert_eq!(rx.header_filled, PIFS_LENGTH_PREFIX_LEN);
        assert_eq!(
            rx.payload_filled, 1000,
            "must preserve 1000 partial payload bytes"
        );
        body_gate_tx.send(()).unwrap();

        // Final recv resumes from exact byte offset and returns intact frame.
        let got = rx.recv().await.unwrap().unwrap();
        assert_eq!(got, expected);
        rx.drain_clean_eof().await.unwrap();
        srv_conn.close(VarInt::from_u32(0), b"ok");
        client_task.await.unwrap();
    }

    #[tokio::test]
    async fn pifs_receiver_drain_clean_eof_disarms_and_rejects_trailing_bytes() {
        let (srv_conn, cli_conn) = raw_quinn_pair().await;
        let msg = PifsMessage::FileReject(FileReject {
            transfer_id: 1,
            reason: FileRejectReason::UserDenied,
        });
        let expected = msg.clone();

        // Case 1: clean FIN succeeds and disarms StopOnDropRecv.
        let (fin_done_tx, fin_done_rx) = tokio::sync::oneshot::channel();
        let s1 = srv_conn.clone();
        let server_clean = tokio::spawn(async move {
            let chan = PifsChannel::accept(&s1).await.unwrap();
            let (mut tx, mut rx) = chan.split();
            assert_eq!(rx.recv().await.unwrap(), Some(expected));
            rx.drain_clean_eof().await.unwrap();
            // Dropping `rx` after drain_clean_eof() must not send STOP_SENDING.
            drop(rx);
            tx.finish().unwrap();
            fin_done_rx.await.unwrap();
        });

        let mut c1 = PifsChannel::open(&cli_conn).await.unwrap();
        c1.send(&msg).await.unwrap();
        c1.finish_send().unwrap();
        assert!(c1.recv().await.unwrap().is_none());
        fin_done_tx.send(()).unwrap();
        server_clean.await.unwrap();

        // Case 2: unexpected trailing bytes after frame cause drain_clean_eof() to error.
        let s2 = srv_conn.clone();
        let server_dirty = tokio::spawn(async move {
            let chan = PifsChannel::accept(&s2).await.unwrap();
            let (_tx, mut rx) = chan.split();
            assert_eq!(rx.recv().await.unwrap(), Some(msg));
            let err = rx.drain_clean_eof().await.unwrap_err();
            assert!(
                err.to_string().contains("trailing bytes"),
                "unexpected error: {err}"
            );
        });

        let (mut tx2, _rx2) = cli_conn.open_bi().await.unwrap();
        tx2.write_all(&encode_pifs_stream_header()).await.unwrap();
        let frame = encode_pifs_frame(&PifsMessage::FileReject(FileReject {
            transfer_id: 1,
            reason: FileRejectReason::UserDenied,
        }))
        .unwrap();
        tx2.write_all(&frame).await.unwrap();
        tx2.write_all(b"!").await.unwrap();
        tx2.finish().unwrap();
        server_dirty.await.unwrap();

        // Case 3: partial frame buffered refuses drain_clean_eof().
        let s3 = srv_conn.clone();
        let server_partial = tokio::spawn(async move {
            let chan = PifsChannel::accept(&s3).await.unwrap();
            let (_tx, mut rx) = chan.split();
            tokio::select! {
                res = rx.recv() => panic!("expected stall mid-header, got {res:?}"),
                () = tokio::time::sleep(std::time::Duration::from_millis(25)) => {}
            }
            let err = rx.drain_clean_eof().await.unwrap_err();
            assert!(
                err.to_string().contains("partial frame"),
                "unexpected error: {err}"
            );
        });

        let (mut tx3, _rx3) = cli_conn.open_bi().await.unwrap();
        tx3.write_all(&encode_pifs_stream_header()).await.unwrap();
        tx3.write_all(&[0x10]).await.unwrap();
        server_partial.await.unwrap();

        cli_conn.close(VarInt::from_u32(0), b"done");
    }
}
