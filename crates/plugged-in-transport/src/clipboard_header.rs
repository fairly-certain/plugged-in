//! Canonical bulk clipboard stream header codec shared by the `quinn` and `iroh` transports.
//!
//! Wire layout: `[offer_id: u64 LE][mime_len: u32 LE][mime][data_len: u32 LE]`.

use crate::quic::TransportError;

/// Cap on a received bulk clipboard payload.
pub const MAX_CLIPBOARD_BYTES: usize = 32 * 1024 * 1024;
/// Cap on a received bulk clipboard MIME type.
pub const MAX_CLIPBOARD_MIME_BYTES: usize = 256;
/// Fixed prefix length: `offer_id: u64 LE` + `mime_len: u32 LE`.
pub const BULK_HEADER_PREFIX_LEN: usize = 12;
/// Fixed trailer length after the MIME bytes: `data_len: u32 LE`.
pub const BULK_HEADER_TRAILER_LEN: usize = 4;

/// Total header length for a given MIME byte length.
#[must_use]
pub const fn bulk_header_total_len(mime_len: usize) -> usize {
    BULK_HEADER_PREFIX_LEN + mime_len + BULK_HEADER_TRAILER_LEN
}

/// Encode the bulk clipboard stream header.
pub fn encode_bulk_header(
    offer_id: u64,
    mime_type: &str,
    data_len: usize,
) -> Result<Vec<u8>, TransportError> {
    let mime_bytes = mime_type.as_bytes();
    let mime_len = u32::try_from(mime_bytes.len())
        .map_err(|_| TransportError::Config("clipboard mime_type exceeds u32".into()))?;
    let data_len = u32::try_from(data_len)
        .map_err(|_| TransportError::Config("clipboard payload exceeds u32 length".into()))?;
    let mut header = Vec::with_capacity(bulk_header_total_len(mime_bytes.len()));
    header.extend_from_slice(&offer_id.to_le_bytes());
    header.extend_from_slice(&mime_len.to_le_bytes());
    header.extend_from_slice(mime_bytes);
    header.extend_from_slice(&data_len.to_le_bytes());
    Ok(header)
}

/// Read and validate `mime_len` from the 12-byte header prefix.
pub fn bulk_header_mime_len(prefix: &[u8]) -> Result<usize, TransportError> {
    if prefix.len() < BULK_HEADER_PREFIX_LEN {
        return Err(TransportError::Config(
            "truncated clipboard header prefix".into(),
        ));
    }
    let mut mime_len_bytes = [0u8; 4];
    mime_len_bytes.copy_from_slice(&prefix[8..12]);
    let mime_len = u32::from_le_bytes(mime_len_bytes) as usize;
    if mime_len > MAX_CLIPBOARD_MIME_BYTES {
        return Err(TransportError::Config("clipboard mime_type > 256B".into()));
    }
    Ok(mime_len)
}

/// Decode and validate a complete bulk clipboard header, returning `(offer_id, mime, data_len)`.
pub fn decode_bulk_header(header: &[u8]) -> Result<(u64, String, usize), TransportError> {
    let mime_len = bulk_header_mime_len(header)?;
    let total_len = bulk_header_total_len(mime_len);
    if header.len() != total_len {
        return Err(TransportError::Config(
            "clipboard header length mismatch".into(),
        ));
    }
    let mut offer_bytes = [0u8; 8];
    offer_bytes.copy_from_slice(&header[0..8]);
    let offer_id = u64::from_le_bytes(offer_bytes);
    let mime = String::from_utf8(
        header[BULK_HEADER_PREFIX_LEN..BULK_HEADER_PREFIX_LEN + mime_len].to_vec(),
    )
    .map_err(|e| TransportError::Config(format!("invalid clipboard mime utf8: {e}")))?;
    let data_len_start = BULK_HEADER_PREFIX_LEN + mime_len;
    let mut len_buf = [0u8; 4];
    len_buf.copy_from_slice(&header[data_len_start..total_len]);
    let data_len = u32::from_le_bytes(len_buf) as usize;
    if data_len > MAX_CLIPBOARD_BYTES {
        return Err(TransportError::Config(
            "clipboard payload exceeds 32 MiB cap".into(),
        ));
    }
    Ok((offer_id, mime, data_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_header_fields() {
        let header = encode_bulk_header(0x0102_0304_0506_0708, "text/plain", 1234).unwrap();
        assert_eq!(header.len(), bulk_header_total_len("text/plain".len()));
        assert_eq!(
            decode_bulk_header(&header).unwrap(),
            (0x0102_0304_0506_0708, "text/plain".to_string(), 1234)
        );
        assert_eq!(bulk_header_mime_len(&header[..12]).unwrap(), 10);
    }

    #[test]
    fn accepts_empty_mime_and_max_payload() {
        let header = encode_bulk_header(7, "", MAX_CLIPBOARD_BYTES).unwrap();
        assert_eq!(header.len(), 16);
        assert_eq!(
            decode_bulk_header(&header).unwrap(),
            (7, String::new(), MAX_CLIPBOARD_BYTES)
        );
    }

    #[test]
    fn rejects_oversized_mime_cap() {
        let mut header = encode_bulk_header(1, "text/plain", 0).unwrap();
        let oversized = (MAX_CLIPBOARD_MIME_BYTES + 1) as u32;
        header[8..12].copy_from_slice(&oversized.to_le_bytes());
        let err = bulk_header_mime_len(&header[..12]).unwrap_err();
        assert!(err.to_string().contains("mime_type > 256B"));
    }

    #[test]
    fn rejects_oversized_payload_cap() {
        let mut header = encode_bulk_header(1, "text/plain", 0).unwrap();
        let oversized = (MAX_CLIPBOARD_BYTES + 1) as u32;
        let data_len_start = BULK_HEADER_PREFIX_LEN + "text/plain".len();
        header[data_len_start..data_len_start + 4].copy_from_slice(&oversized.to_le_bytes());
        let err = decode_bulk_header(&header).unwrap_err();
        assert!(err.to_string().contains("32 MiB cap"));
    }

    #[test]
    fn rejects_invalid_utf8_mime() {
        let mut header = encode_bulk_header(1, "ab", 0).unwrap();
        header[BULK_HEADER_PREFIX_LEN] = 0xFF;
        let err = decode_bulk_header(&header).unwrap_err();
        assert!(err.to_string().contains("invalid clipboard mime utf8"));
    }

    #[test]
    fn rejects_truncated_or_mismatched_header() {
        assert!(bulk_header_mime_len(&[0u8; 11]).is_err());
        assert!(decode_bulk_header(&[0u8; 12]).is_err());
        let header = encode_bulk_header(1, "text/plain", 0).unwrap();
        assert!(decode_bulk_header(&header[..header.len() - 1]).is_err());
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn rejects_u32_overflow_on_encode() {
        assert!(encode_bulk_header(1, "text/plain", usize::MAX).is_err());
    }
}
