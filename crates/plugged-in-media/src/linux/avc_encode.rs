//! Linux hardware/fallback H.264 / AVC uplink camera encoder using runtime-`dlopen` GStreamer 1.x.
//!
//! Encoder selection order:
//! 1. `vah264enc` (AMD/Intel VA-API on `/dev/dri/renderD128`)
//! 2. `openh264enc` (software fallback for headless CI / non-VA-API hosts)
//! 3. `x264enc` (software fallback if `openh264enc` is unavailable)
//!
//! Emits uniform Annex-B SPS/PPS (`CVCF`) and Annex-B access units (`CVSL`) via [`crate::camera`].

use std::collections::VecDeque;
use std::ffi::c_void;
use std::path::Path;
use std::ptr;
use std::time::Duration;

use crate::camera::{
    CameraEncodeConfig, CameraEncodedFrame, contains_avc_idr, extract_annex_b_sps_pps,
    validate_nv12_plane_geometry,
};
use crate::linux::gst_ffi::{
    GST_CLOCK_TIME_NONE, GST_FLOW_OK, GST_MAP_READ, GST_STATE_CHANGE_FAILURE, GST_STATE_NULL,
    GST_STATE_PLAYING, GstApi, GstBufferHeader, GstMapInfo, OwnedGstSample,
};
use crate::types::MediaError;

const VAAPI_RENDER_NODE: &str = "/dev/dri/renderD128";
const KEYFRAME_PULL_TIMEOUT_NS: u64 = 250_000_000;
const PFRAME_PULL_TIMEOUT_NS: u64 = 100_000_000;
const MAX_UNEMITTED_FRAMES: usize = 8;
const MAX_UNMATCHED_DRAIN_ITERS: usize = 8;
/// Match GStreamer `GstVideoEncoder`'s 1000-hour `min_pts` floor (`vah264enc` / `x264enc`)
/// so output buffer PTS equals input buffer PTS without offset rewriting.
const GST_BASE_PTS_NS: u64 = 1000 * 3600 * 1_000_000_000;

/// Concrete GStreamer H.264 encoder plugin backing [`LinuxAvcEncoder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxAvcBackend {
    VaH264,
    OpenH264,
    X264,
}

impl LinuxAvcBackend {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VaH264 => "vah264enc",
            Self::OpenH264 => "openh264enc",
            Self::X264 => "x264enc",
        }
    }
}

fn pipeline_desc_for(backend: LinuxAvcBackend, config: CameraEncodeConfig) -> String {
    let w = config.width;
    let h = config.height;
    let fps = config.fps;
    let key_int = u32::from(fps) * 2;
    let bitrate_kbps = config.bitrate_kbps;
    let enc_frag = match backend {
        LinuxAvcBackend::VaH264 => format!(
            "vah264enc name=enc b-frames=0 target-usage=6 rate-control=cbr bitrate={bitrate_kbps} key-int-max={key_int} ref-frames=1 aud=true"
        ),
        LinuxAvcBackend::OpenH264 => {
            let bitrate_bps = bitrate_kbps.saturating_mul(1000);
            format!(
                "videoconvert ! video/x-raw,format=I420 ! openh264enc name=enc bitrate={bitrate_bps} gop-size={key_int} rate-control=bitrate complexity=low usage-type=camera enable-frame-skip=false"
            )
        }
        LinuxAvcBackend::X264 => format!(
            "x264enc name=enc bitrate={bitrate_kbps} key-int-max={key_int} bframes=0 tune=zerolatency speed-preset=ultrafast byte-stream=true aud=true"
        ),
    };
    format!(
        "appsrc name=src is-live=true format=time do-timestamp=false block=false \
         caps=video/x-raw,format=NV12,width={w},height={h},framerate={fps}/1 \
         ! {enc_frag} \
         ! h264parse config-interval=-1 \
         ! video/x-h264,stream-format=byte-stream,alignment=au \
         ! appsink name=sink sync=false drop=false max-buffers=4"
    )
}

struct PipelineHandles {
    pipeline: *mut c_void,
    bus: *mut c_void,
    appsrc: *mut c_void,
    enc: *mut c_void,
    appsink: *mut c_void,
}

impl PipelineHandles {
    fn build(
        api: &'static GstApi,
        backend: LinuxAvcBackend,
        config: CameraEncodeConfig,
    ) -> Result<Self, MediaError> {
        let desc = pipeline_desc_for(backend, config);
        let pipeline = api.parse_launch(&desc).map_err(MediaError::Unavailable)?;

        // SAFETY: `pipeline` is a valid `GstPipeline` just created by `parse_launch`.
        let bus = unsafe { (api.gst_element_get_bus)(pipeline) };
        if bus.is_null() {
            // SAFETY: Releases owned `pipeline` on setup error.
            unsafe { (api.gst_object_unref)(pipeline) };
            return Err(MediaError::Unavailable(
                "gst_element_get_bus returned null".into(),
            ));
        }
        // SAFETY: `pipeline` is a valid `GstPipeline`.
        let appsrc = unsafe { api.bin_get_by_name(pipeline, "src") }.map_err(|e| {
            // SAFETY: Releases owned objects on setup error.
            unsafe {
                (api.gst_object_unref)(bus);
                (api.gst_object_unref)(pipeline);
            }
            MediaError::Unavailable(e)
        })?;
        // SAFETY: `pipeline` is a valid `GstPipeline`.
        let enc = unsafe { api.bin_get_by_name(pipeline, "enc") }.map_err(|e| {
            // SAFETY: Releases owned elements on setup error.
            unsafe {
                (api.gst_object_unref)(appsrc);
                (api.gst_object_unref)(bus);
                (api.gst_object_unref)(pipeline);
            }
            MediaError::Unavailable(e)
        })?;
        // SAFETY: `pipeline` is a valid `GstPipeline`.
        let appsink = unsafe { api.bin_get_by_name(pipeline, "sink") }.map_err(|e| {
            // SAFETY: Releases owned elements on setup error.
            unsafe {
                (api.gst_object_unref)(enc);
                (api.gst_object_unref)(appsrc);
                (api.gst_object_unref)(bus);
                (api.gst_object_unref)(pipeline);
            }
            MediaError::Unavailable(e)
        })?;

        // SAFETY: Start the newly built pipeline; roll back to NULL and unref on failure.
        let state_rc = unsafe { (api.gst_element_set_state)(pipeline, GST_STATE_PLAYING) };
        if state_rc == GST_STATE_CHANGE_FAILURE {
            // SAFETY: Pop optional bus error/EOS before tearing down the failed pipeline.
            let bus_err = match unsafe { api.pop_bus_error_or_eos_from_bus(bus) } {
                Some(crate::linux::gst_ffi::GstBusEvent::Error(e)) => Some(e),
                Some(crate::linux::gst_ffi::GstBusEvent::Eos) => Some("unexpected EOS".into()),
                None => None,
            };
            // SAFETY: Transition to NULL and release all element references.
            unsafe {
                let _ = (api.gst_element_set_state)(pipeline, GST_STATE_NULL);
                (api.gst_object_unref)(enc);
                (api.gst_object_unref)(appsrc);
                (api.gst_object_unref)(appsink);
                (api.gst_object_unref)(bus);
                (api.gst_object_unref)(pipeline);
            }
            return Err(MediaError::Unavailable(format!(
                "{} failed to enter PLAYING: {}",
                backend.as_str(),
                bus_err.unwrap_or_else(|| "state change failure".into())
            )));
        }

        Ok(Self {
            pipeline,
            bus,
            appsrc,
            enc,
            appsink,
        })
    }

    fn teardown(self, api: &'static GstApi) {
        // SAFETY: Sole owner stops the pipeline (`GST_STATE_NULL`) before unreffing all objects.
        unsafe {
            let _ = (api.gst_element_set_state)(self.pipeline, GST_STATE_NULL);
            (api.gst_object_unref)(self.enc);
            (api.gst_object_unref)(self.appsrc);
            (api.gst_object_unref)(self.appsink);
            (api.gst_object_unref)(self.bus);
            (api.gst_object_unref)(self.pipeline);
        }
    }
}

/// Real-time Linux GStreamer H.264 uplink camera encoder (`vah264enc` with software fallback).
pub struct LinuxAvcEncoder {
    api: &'static GstApi,
    backend: LinuxAvcBackend,
    config: CameraEncodeConfig,
    handles: Option<PipelineHandles>,
    cached_sps_pps: Vec<u8>,
    pending_ts: VecDeque<(u64, u64)>,
    frame_index: u64,
    need_initial_keyframe: bool,
    nv12_scratch: Vec<u8>,
}

// SAFETY: All GStreamer element handles are exclusively owned by `self` and accessed via `&mut self`.
unsafe impl Send for LinuxAvcEncoder {}

impl LinuxAvcEncoder {
    /// Create a Linux H.264 encoder selecting `vah264enc` if available, else `openh264enc`,
    /// else `x264enc`.
    pub fn new(config: CameraEncodeConfig) -> Result<Self, MediaError> {
        config.validate()?;
        let mut candidates = Vec::with_capacity(3);
        if Path::new(VAAPI_RENDER_NODE).exists() {
            candidates.push(LinuxAvcBackend::VaH264);
        }
        candidates.push(LinuxAvcBackend::OpenH264);
        candidates.push(LinuxAvcBackend::X264);

        let mut errors = Vec::new();
        for backend in candidates {
            match Self::with_backend(config, backend) {
                Ok(enc) => return Ok(enc),
                Err(err) => errors.push(format!("{}: {err}", backend.as_str())),
            }
        }
        Err(MediaError::Unavailable(format!(
            "no Linux H.264 encoder available ({})",
            errors.join("; ")
        )))
    }

    /// Create a Linux H.264 encoder forcing a specific backend plugin.
    pub fn with_backend(
        config: CameraEncodeConfig,
        backend: LinuxAvcBackend,
    ) -> Result<Self, MediaError> {
        config.validate()?;
        let api = GstApi::get().map_err(MediaError::Unavailable)?;
        let handles = PipelineHandles::build(api, backend, config)?;

        let stride = (config.width as usize).checked_add(3).map_or(0, |v| v & !3);
        let aligned_h = (config.height as usize)
            .checked_add(1)
            .map_or(0, |v| v & !1);
        let scratch_len = stride
            .saturating_mul(aligned_h)
            .saturating_add(stride.saturating_mul(config.height as usize / 2));

        Ok(Self {
            api,
            backend,
            config,
            handles: Some(handles),
            cached_sps_pps: Vec::new(),
            pending_ts: VecDeque::with_capacity(MAX_UNEMITTED_FRAMES),
            frame_index: 0,
            need_initial_keyframe: true,
            nv12_scratch: vec![0u8; scratch_len],
        })
    }

    fn ensure_pipeline(&mut self) -> Result<&PipelineHandles, MediaError> {
        if self.handles.is_none() {
            let handles = PipelineHandles::build(self.api, self.backend, self.config)?;
            self.handles = Some(handles);
            self.need_initial_keyframe = true;
        }
        Ok(self.handles.as_ref().expect("pipeline initialized"))
    }

    fn check_bus(&self) -> Result<(), MediaError> {
        let Some(h) = self.handles.as_ref() else {
            return Err(MediaError::Unavailable(
                "GStreamer H.264 pipeline not active".into(),
            ));
        };
        // SAFETY: `h.bus` is live for the lifetime of `self.handles`.
        match unsafe { self.api.pop_bus_error_or_eos_from_bus(h.bus) } {
            Some(crate::linux::gst_ffi::GstBusEvent::Error(err)) => Err(MediaError::Unavailable(
                format!("GStreamer H.264 encoder bus error: {err}"),
            )),
            Some(crate::linux::gst_ffi::GstBusEvent::Eos) => Err(MediaError::Unavailable(
                "GStreamer H.264 encoder pipeline reached EOS".into(),
            )),
            None => Ok(()),
        }
    }

    /// Selected encoder backend (`vah264enc`, `openh264enc`, or `x264enc`).
    #[must_use]
    pub const fn backend(&self) -> LinuxAvcBackend {
        self.backend
    }

    /// Active encoder configuration.
    #[must_use]
    pub const fn config(&self) -> CameraEncodeConfig {
        self.config
    }

    /// Most recently extracted Annex-B SPS/PPS bytes, if any.
    #[must_use]
    pub fn cached_sps_pps(&self) -> &[u8] {
        &self.cached_sps_pps
    }

    /// Send an upstream `GstForceKeyUnit` event (`all_headers = TRUE`) on the encoder's `src`
    /// pad to force an IDR with SPS/PPS. Returns `Err` if `gst_pad_send_event` rejects the event.
    pub fn request_keyframe(&self) -> Result<(), MediaError> {
        let h = self
            .handles
            .as_ref()
            .ok_or_else(|| MediaError::Unavailable("GStreamer H.264 pipeline not active".into()))?;
        // SAFETY: `h.enc` is live; `pad` is unreffed before returning; `gst_pad_send_event`
        // takes ownership of `ev` and routes upstream events sent to a `src` pad into `h.enc`.
        let accepted = unsafe {
            let pad = (self.api.gst_element_get_static_pad)(h.enc, c"src".as_ptr());
            if pad.is_null() {
                return Err(MediaError::Unavailable(
                    "encoder static src pad unavailable".into(),
                ));
            }
            let ev =
                (self.api.gst_video_event_new_upstream_force_key_unit)(GST_CLOCK_TIME_NONE, 1, 0);
            if ev.is_null() {
                (self.api.gst_object_unref)(pad);
                return Err(MediaError::Unavailable(
                    "gst_video_event_new_upstream_force_key_unit returned null".into(),
                ));
            }
            let rc = (self.api.gst_pad_send_event)(pad, ev);
            (self.api.gst_object_unref)(pad);
            rc != 0
        };
        if !accepted {
            return Err(MediaError::Unavailable(
                "gst_pad_send_event(ForceKeyUnit) returned FALSE".into(),
            ));
        }
        Ok(())
    }

    /// Dynamically adjust target encoding bitrate (kbps).
    pub fn set_bitrate_kbps(&mut self, bitrate_kbps: u32) -> Result<(), MediaError> {
        if bitrate_kbps == 0 {
            return Err(MediaError::InvalidBitstream(
                "bitrate_kbps must be >= 1".into(),
            ));
        }
        let clamped = bitrate_kbps.clamp(64, 50_000);
        self.config.bitrate_kbps = clamped;
        let Some(h) = self.handles.as_ref() else {
            return Ok(());
        };
        let prop_val = match self.backend {
            LinuxAvcBackend::OpenH264 => clamped.saturating_mul(1000),
            LinuxAvcBackend::VaH264 | LinuxAvcBackend::X264 => clamped,
        };
        // SAFETY: `h.enc` is a live GStreamer encoder element with writable `guint bitrate`.
        unsafe { self.api.set_uint_property(h.enc, "bitrate", prop_val) }
            .map_err(MediaError::Unavailable)
    }

    /// Rebuild the GStreamer pipeline cleanly so no buffered frame can leak across transitions.
    pub fn reset(&mut self) {
        if let Some(old) = self.handles.take() {
            old.teardown(self.api);
        }
        self.cached_sps_pps.clear();
        self.pending_ts.clear();
        self.need_initial_keyframe = true;
        if let Ok(fresh) = PipelineHandles::build(self.api, self.backend, self.config) {
            self.handles = Some(fresh);
        }
    }

    /// Validate NV12 planes, push into `appsrc`, and pull the encoded Annex-B access unit.
    /// Returns `Ok(None)` if the encoder has not yet emitted a sample within the pull window.
    #[allow(clippy::too_many_arguments)]
    pub fn encode_nv12(
        &mut self,
        y: &[u8],
        uv: &[u8],
        width: u32,
        height: u32,
        y_stride: usize,
        uv_stride: usize,
        capture_ts_us: u64,
        force_keyframe: bool,
    ) -> Result<Option<CameraEncodedFrame>, MediaError> {
        validate_nv12_plane_geometry(y, uv, width, height, y_stride, uv_stride)?;
        if width != self.config.width || height != self.config.height {
            return Err(MediaError::InvalidDimensions { width, height });
        }

        let _ = self.ensure_pipeline()?;
        self.check_bus()?;

        if self.pending_ts.len() >= MAX_UNEMITTED_FRAMES {
            return Err(MediaError::Unavailable(
                "GStreamer H.264 encoder stalled without output".into(),
            ));
        }

        if force_keyframe || self.need_initial_keyframe {
            self.request_keyframe()?;
            self.need_initial_keyframe = false;
        }

        // Pack into GStreamer's default 4-byte row-aligned NV12 layout.
        let w = width as usize;
        let h = height as usize;
        let uv_h = h / 2;
        let dst_stride = w
            .checked_add(3)
            .map(|v| v & !3)
            .ok_or(MediaError::InvalidDimensions { width, height })?;
        let aligned_h = h
            .checked_add(1)
            .map(|v| v & !1)
            .ok_or(MediaError::InvalidDimensions { width, height })?;
        let uv_offset = dst_stride
            .checked_mul(aligned_h)
            .ok_or(MediaError::InvalidDimensions { width, height })?;
        let total = uv_offset
            .checked_add(
                dst_stride
                    .checked_mul(uv_h)
                    .ok_or(MediaError::InvalidDimensions { width, height })?,
            )
            .ok_or(MediaError::InvalidDimensions { width, height })?;

        if self.nv12_scratch.len() != total {
            self.nv12_scratch.resize(total, 0);
        }
        for row in 0..h {
            let src_start = row * y_stride;
            let dst_start = row * dst_stride;
            self.nv12_scratch[dst_start..dst_start + w]
                .copy_from_slice(&y[src_start..src_start + w]);
        }
        for row in 0..uv_h {
            let src_start = row * uv_stride;
            let dst_start = uv_offset + row * dst_stride;
            self.nv12_scratch[dst_start..dst_start + w]
                .copy_from_slice(&uv[src_start..src_start + w]);
        }

        let fps = u64::from(self.config.fps.max(1));
        let dur_ns = Duration::from_secs(1).as_nanos() as u64 / fps;
        let pts_ns = GST_BASE_PTS_NS.saturating_add(self.frame_index.saturating_mul(dur_ns));
        self.frame_index = self.frame_index.wrapping_add(1);

        // SAFETY: Allocates and fills an owned `GstBuffer` of exact size `total`.
        let buf =
            unsafe { (self.api.gst_buffer_new_allocate)(ptr::null_mut(), total, ptr::null_mut()) };
        if buf.is_null() {
            return Err(MediaError::Unavailable(
                "gst_buffer_new_allocate returned null".into(),
            ));
        }
        // SAFETY: `buf` is freshly allocated and exclusively owned here before `push_buffer`.
        let filled = unsafe {
            (self.api.gst_buffer_fill)(buf, 0, self.nv12_scratch.as_ptr().cast::<c_void>(), total)
        };
        if filled != total {
            // SAFETY: Releases owned `buf` because ownership was never transferred to `appsrc`.
            unsafe { (self.api.gst_mini_object_unref)(buf) };
            return Err(MediaError::Unavailable(format!(
                "gst_buffer_fill short write ({filled} != {total})"
            )));
        }
        // SAFETY: `buf` is uniquely owned prior to `gst_app_src_push_buffer`.
        unsafe {
            let hdr = buf.cast::<GstBufferHeader>();
            (*hdr).pts = pts_ns;
            (*hdr).duration = dur_ns;
        }

        let appsrc = self.handles.as_ref().expect("pipeline present").appsrc;
        // SAFETY: `gst_app_src_push_buffer` takes ownership of `buf`.
        let push_rc = unsafe { (self.api.gst_app_src_push_buffer)(appsrc, buf) };
        if push_rc != GST_FLOW_OK {
            self.check_bus()?;
            return Err(MediaError::Unavailable(format!(
                "gst_app_src_push_buffer failed ({push_rc}): flow error"
            )));
        }
        self.pending_ts.push_back((pts_ns, capture_ts_us));

        let timeout_ns = if force_keyframe {
            KEYFRAME_PULL_TIMEOUT_NS
        } else {
            PFRAME_PULL_TIMEOUT_NS
        };
        self.pull_one_sample(timeout_ns)
    }

    fn pull_one_sample(
        &mut self,
        timeout_ns: u64,
    ) -> Result<Option<CameraEncodedFrame>, MediaError> {
        let appsink = self.handles.as_ref().expect("pipeline present").appsink;
        for iter in 0..MAX_UNMATCHED_DRAIN_ITERS {
            let wait_ns = if iter == 0 { timeout_ns } else { 0 };
            // SAFETY: `appsink` is live; returns null or an owned `GstSample*`.
            let raw_sample = unsafe { (self.api.gst_app_sink_try_pull_sample)(appsink, wait_ns) };
            if raw_sample.is_null() {
                self.check_bus()?;
                return Ok(None);
            }
            // SAFETY: `raw_sample` is non-null and owned by this call.
            let sample = unsafe { OwnedGstSample::from_owned(self.api, raw_sample) };
            // SAFETY: `sample.raw()` is pinned for the lifetime of `sample`.
            let buf = unsafe { (self.api.gst_sample_get_buffer)(sample.raw()) };
            if buf.is_null() {
                return Err(MediaError::InvalidBitstream(
                    "GStreamer appsink sample contained null buffer".into(),
                ));
            }

            // SAFETY: Reading `pts` from the immutable sample buffer header.
            let out_pts = unsafe { (*buf.cast::<GstBufferHeader>()).pts };
            let Some(pos) = (out_pts != GST_CLOCK_TIME_NONE)
                .then(|| self.pending_ts.iter().position(|(p, _)| *p == out_pts))
                .flatten()
            else {
                // Drop any sample whose PTS is not in the tracked pending queue (no fallback).
                continue;
            };
            let (_, capture_ts_us) = self.pending_ts.remove(pos).expect("position exists");

            let mut map = GstMapInfo {
                memory: ptr::null_mut(),
                flags: 0,
                data: ptr::null_mut(),
                size: 0,
                maxsize: 0,
                user_data: [ptr::null_mut(); 4],
                _gst_reserved: [ptr::null_mut(); 4],
            };
            // SAFETY: Maps `buf` read-only; paired with `gst_buffer_unmap` below before return.
            let mapped = unsafe { (self.api.gst_buffer_map)(buf, &mut map, GST_MAP_READ) };
            if mapped == 0 || map.data.is_null() || map.size == 0 {
                if mapped != 0 {
                    // SAFETY: Paired with successful `gst_buffer_map`.
                    unsafe { (self.api.gst_buffer_unmap)(buf, &mut map) };
                }
                return Err(MediaError::InvalidBitstream(
                    "failed to map encoded H.264 GstBuffer".into(),
                ));
            }
            // SAFETY: `map.data` is valid for `map.size` bytes until `gst_buffer_unmap`.
            let bytes = unsafe { std::slice::from_raw_parts(map.data, map.size) }.to_vec();
            // SAFETY: Unmaps the buffer mapped above.
            unsafe { (self.api.gst_buffer_unmap)(buf, &mut map) };

            if let Some(sps_pps) = extract_annex_b_sps_pps(&bytes) {
                self.cached_sps_pps = sps_pps;
            }
            let is_keyframe = contains_avc_idr(&bytes);

            return Ok(Some(CameraEncodedFrame {
                data: bytes,
                sps_pps: self.cached_sps_pps.clone(),
                is_keyframe,
                capture_ts_us,
                width: self.config.width as u16,
                height: self.config.height as u16,
            }));
        }
        Ok(None)
    }
}

impl Drop for LinuxAvcEncoder {
    fn drop(&mut self) {
        if let Some(handles) = self.handles.take() {
            handles.teardown(self.api);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::avc::parse_avc_annex_b;

    fn run_three_frame_smoke(mut enc: LinuxAvcEncoder) {
        let w = enc.config().width;
        let h = enc.config().height;
        let mut saw_sps_pps = false;
        let mut saw_idr = false;
        let mut saw_forced_idr = false;

        for idx in 0..3u64 {
            let y_val = 40u8.saturating_add((idx * 50) as u8);
            let y = vec![y_val; (w * h) as usize];
            let uv = vec![128u8; (w * h / 2) as usize];
            let ts = 100_000 + idx * 33_333;
            let force_idr = idx == 2;
            let frame = enc
                .encode_nv12(&y, &uv, w, h, w as usize, w as usize, ts, force_idr)
                .expect("encode frame")
                .expect("expected encoded frame");

            assert_eq!(frame.width, w as u16);
            assert_eq!(frame.height, h as u16);
            assert_eq!(frame.capture_ts_us, ts);

            let au = parse_avc_annex_b(&frame.data).expect("valid Annex-B AU");
            assert!(au.has_vcl_slice, "frame {idx} must carry a VCL slice");

            if !frame.sps_pps.is_empty() {
                assert!(extract_annex_b_sps_pps(&frame.sps_pps).is_some());
                saw_sps_pps = true;
            }
            if idx == 0 && frame.is_keyframe {
                assert!(contains_avc_idr(&frame.data));
                saw_idr = true;
            }
            if idx == 2 && frame.is_keyframe {
                assert!(contains_avc_idr(&frame.data));
                saw_forced_idr = true;
            }
        }
        assert!(
            saw_sps_pps,
            "backend {} must emit SPS/PPS",
            enc.backend().as_str()
        );
        assert!(
            saw_idr,
            "backend {} must emit initial IDR",
            enc.backend().as_str()
        );
        assert!(
            saw_forced_idr,
            "backend {} must honor forced IDR on frame 2",
            enc.backend().as_str()
        );
    }

    #[test]
    fn linux_avc_encoder_default_encodes_three_nv12_frames() {
        let cfg = CameraEncodeConfig {
            width: 640,
            height: 360,
            fps: 30,
            bitrate_kbps: 1500,
        };
        let enc = match LinuxAvcEncoder::new(cfg) {
            Ok(enc) => enc,
            Err(err) => {
                eprintln!("SKIP: linux_avc_encoder_default unavailable: {err}");
                return;
            }
        };
        eprintln!(
            "linux_avc_encoder_default selected backend={}",
            enc.backend().as_str()
        );
        run_three_frame_smoke(enc);
    }

    #[test]
    fn linux_avc_encoder_openh264_fallback_encodes_three_nv12_frames() {
        let cfg = CameraEncodeConfig {
            width: 640,
            height: 360,
            fps: 30,
            bitrate_kbps: 1500,
        };
        match LinuxAvcEncoder::with_backend(cfg, LinuxAvcBackend::OpenH264) {
            Ok(enc) => {
                eprintln!("linux_avc_encoder_openh264 executing");
                run_three_frame_smoke(enc);
            }
            Err(err) => {
                eprintln!("SKIP: linux_avc_encoder_openh264 unavailable: {err}");
            }
        }
    }

    #[test]
    fn linux_avc_encoder_x264_fallback_encodes_three_nv12_frames() {
        let cfg = CameraEncodeConfig {
            width: 640,
            height: 360,
            fps: 30,
            bitrate_kbps: 1500,
        };
        match LinuxAvcEncoder::with_backend(cfg, LinuxAvcBackend::X264) {
            Ok(enc) => {
                eprintln!("linux_avc_encoder_x264 executing");
                run_three_frame_smoke(enc);
            }
            Err(err) => {
                eprintln!("SKIP: linux_avc_encoder_x264 unavailable: {err}");
            }
        }
    }

    #[test]
    fn linux_avc_encoder_rejects_bad_geometry() {
        let cfg = CameraEncodeConfig {
            width: 640,
            height: 360,
            fps: 30,
            bitrate_kbps: 1500,
        };
        let mut enc = match LinuxAvcEncoder::new(cfg) {
            Ok(enc) => enc,
            Err(err) => {
                eprintln!("SKIP: linux_avc_encoder_rejects_bad_geometry unavailable: {err}");
                return;
            }
        };
        let short_y = vec![16u8; 640 * 100];
        let uv = vec![128u8; 640 * 180];
        assert!(
            enc.encode_nv12(&short_y, &uv, 640, 360, 640, 640, 0, false)
                .is_err()
        );
    }
}
