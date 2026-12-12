//! GStreamer serialises a fixed caps structure with a named colour space or a
//! range:matrix:transfer:primaries tuple. Do not infer the range from pixel values.
use crate::ColorMatrix;

pub(super) fn negotiated(caps: &str, fallback: ColorMatrix) -> ColorMatrix {
    let Some(value) = caps
        .split(',')
        .find_map(|field| field.trim().strip_prefix("colorimetry="))
    else {
        return fallback;
    };
    let value = value
        .strip_prefix("(string)")
        .unwrap_or(value)
        .trim_matches('"');
    match value {
        "bt709" => ColorMatrix::Bt709Video,
        _ => {
            let mut fields = value.split(':');
            let range = fields.next();
            // VideoToolbox streams can negotiate 1:0:0:0. Matrix 0 leaves
            // BT.709 implicit in this session, but the range is still explicit.
            if !matches!(fields.next(), Some("0" | "3"))
                || fields.next().and_then(|v| v.parse::<u32>().ok()).is_none()
                || fields.next().and_then(|v| v.parse::<u32>().ok()).is_none()
                || fields.next().is_some()
            {
                return fallback;
            }
            match range {
                Some("1") => ColorMatrix::Bt709Full,
                Some("2") => ColorMatrix::Bt709Video,
                _ => fallback,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ColorMatrix::{Bt709Full as Full, Bt709Video as Video};

    #[test]
    fn caps_override_the_session_default_only_for_recognised_ranges() {
        let caps = "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, colorimetry=(string)";
        for (tag, fallback, expected) in [
            ("bt709", Full, Video),
            ("1:3:5:1", Video, Full),
            ("\"1:3:7:1\"", Video, Full),
            ("2:3:5:1", Full, Video),
            ("1:0:0:0", Video, Full),
            ("2:0:0:0", Full, Video),
            ("0:0:0:0", Video, Video),
            ("1:0:0", Video, Video),
            ("1:0:bad:0", Video, Video),
            ("1:3", Video, Video),
            ("1:4:5:1", Video, Video),
            ("0:3:5:1", Full, Full),
            ("bt601", Full, Full),
        ] {
            assert_eq!(
                negotiated(&format!("{caps}{tag}, width=(int)1920"), fallback),
                expected
            );
        }
        assert_eq!(
            negotiated("video/x-raw, format=(string)DMA_DRM", Video),
            Video
        );
    }
}
