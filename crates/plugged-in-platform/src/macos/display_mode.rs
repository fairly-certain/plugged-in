//! Native macOS [`DisplayModeBackend`] over Quartz Display Services.
//!
//! Displays are addressed by their durable `CFUUID` string (`CGDisplayCreateUUIDFromDisplayID`),
//! never by the transient `CGDirectDisplayID`. Modes are matched strictly by durable attributes
//! (logical/pixel size, milli-Hz refresh, orientation); `CGDisplayModeGetIODisplayModeID` is
//! deliberately never bound, read, or persisted.
//!
//! Clean-room, derived from Apple `CoreGraphics/CGDirectDisplay.h`,
//! `CoreGraphics/CGDisplayConfiguration.h`, `ColorSync/ColorSyncDevice.h` and
//! `CoreFoundation/CFUUID.h`.

use std::ffi::c_void;

use crate::display_mode::{DisplayModeBackend, DisplayModeSnapshot, normalize_orientation_deg};
use crate::macos::ffi::{
    CFAllocatorRef, CFDictionaryCreate, CFRelease, CFStringRef, CFTypeRef, CGDirectDisplayID,
    CGError, CGGetOnlineDisplayList, kCFBooleanTrue, kCFStringEncodingUTF8,
    kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks,
};
use crate::traits::PlatformError;

type CGDisplayModeRef = *mut c_void;
type CFArrayRef = *const c_void;
type CFUUIDRef = *const c_void;
type CFIndex = isize;

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    static kCGDisplayShowDuplicateLowResolutionModes: CFStringRef;
    fn CGDisplayCopyDisplayMode(display: CGDirectDisplayID) -> CGDisplayModeRef;
    fn CGDisplayCopyAllDisplayModes(display: CGDirectDisplayID, options: CFTypeRef) -> CFArrayRef;
    fn CGDisplaySetDisplayMode(
        display: CGDirectDisplayID,
        mode: CGDisplayModeRef,
        options: CFTypeRef,
    ) -> CGError;
    fn CGDisplayModeRelease(mode: CGDisplayModeRef);
    fn CGDisplayModeGetWidth(mode: CGDisplayModeRef) -> usize;
    fn CGDisplayModeGetHeight(mode: CGDisplayModeRef) -> usize;
    fn CGDisplayModeGetPixelWidth(mode: CGDisplayModeRef) -> usize;
    fn CGDisplayModeGetPixelHeight(mode: CGDisplayModeRef) -> usize;
    fn CGDisplayModeGetRefreshRate(mode: CGDisplayModeRef) -> f64;
    fn CGDisplayRotation(display: CGDirectDisplayID) -> f64;
}

#[link(name = "ColorSync", kind = "framework")]
unsafe extern "C" {
    fn CGDisplayCreateUUIDFromDisplayID(display: u32) -> CFUUIDRef;
    fn CGDisplayGetDisplayIDFromUUID(uuid: CFUUIDRef) -> u32;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFUUIDCreateString(alloc: CFAllocatorRef, uuid: CFUUIDRef) -> CFStringRef;
    fn CFUUIDCreateFromString(alloc: CFAllocatorRef, uuid_str: CFStringRef) -> CFUUIDRef;
    fn CFStringGetCString(
        the_string: CFStringRef,
        buffer: *mut libc::c_char,
        buffer_size: CFIndex,
        encoding: u32,
    ) -> u8;
    fn CFArrayGetCount(the_array: CFArrayRef) -> CFIndex;
    fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: CFIndex) -> *const c_void;
}

/// Owned CoreFoundation object, `CFRelease`d on drop.
struct CfOwned(CFTypeRef);

impl CfOwned {
    fn new(ptr: CFTypeRef) -> Option<Self> {
        (!ptr.is_null()).then_some(Self(ptr))
    }
}

impl Drop for CfOwned {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a non-null CF object we own via a `Create`/`Copy` call.
        unsafe { CFRelease(self.0) };
    }
}

/// Owned `CGDisplayModeRef`, released on drop.
struct ModeOwned(CGDisplayModeRef);

impl Drop for ModeOwned {
    fn drop(&mut self) {
        // SAFETY: `CGDisplayModeRelease` accepts the mode we own from `CGDisplayCopyDisplayMode`.
        unsafe { CGDisplayModeRelease(self.0) };
    }
}

fn cfstring_to_string(s: CFStringRef) -> Option<String> {
    let mut buf = [0 as libc::c_char; 128];
    // SAFETY: `s` is a valid CFString; `buf` is writable for `buf.len()` bytes.
    let ok = unsafe {
        CFStringGetCString(
            s,
            buf.as_mut_ptr(),
            buf.len() as CFIndex,
            kCFStringEncodingUTF8,
        )
    };
    if ok == 0 {
        return None;
    }
    // SAFETY: `CFStringGetCString` succeeded, so `buf` holds a NUL-terminated C string.
    let c = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
    c.to_str().ok().map(str::to_owned)
}

/// Serialize the process's first Quartz Display Services call: concurrent first-use from several
/// threads can trip CoreGraphics' one-time initialization assertion.
fn ensure_cg_initialized() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        // SAFETY: Read-only CoreGraphics query with no arguments.
        let _ = unsafe { crate::macos::ffi::CGMainDisplayID() };
    });
}

/// Durable UUID string for a (transient) `CGDirectDisplayID`.
#[must_use]
pub fn display_uuid_for_id(display: CGDirectDisplayID) -> Option<String> {
    ensure_cg_initialized();
    // SAFETY: Returns a +1 CFUUID (or null) for any display id.
    let uuid = CfOwned::new(unsafe { CGDisplayCreateUUIDFromDisplayID(display) })?;
    // SAFETY: `uuid.0` is a valid CFUUID; returns a +1 CFString (or null).
    let s = CfOwned::new(unsafe { CFUUIDCreateString(std::ptr::null(), uuid.0) })?;
    cfstring_to_string(s.0)
}

fn online_display_ids() -> Vec<CGDirectDisplayID> {
    ensure_cg_initialized();
    let mut ids = [0u32; 32];
    let mut count = 0u32;
    // SAFETY: Valid writable buffer of `ids.len()` display ids and a valid count pointer.
    let err = unsafe { CGGetOnlineDisplayList(ids.len() as u32, ids.as_mut_ptr(), &raw mut count) };
    if err != 0 {
        return Vec::new();
    }
    ids[..(count as usize).min(ids.len())].to_vec()
}

/// Durable UUID strings of every online display.
#[must_use]
pub fn online_display_uuids() -> Vec<String> {
    online_display_ids()
        .into_iter()
        .filter_map(display_uuid_for_id)
        .collect()
}

/// Resolve a durable display UUID string to its current online `CGDirectDisplayID`.
#[must_use]
pub fn display_id_for_uuid(display_uuid: &str) -> Option<CGDirectDisplayID> {
    ensure_cg_initialized();
    let c = std::ffi::CString::new(display_uuid).ok()?;
    // SAFETY: `c` is a valid NUL-terminated UTF-8 C string.
    let s = CfOwned::new(unsafe {
        crate::macos::ffi::CFStringCreateWithCString(
            std::ptr::null(),
            c.as_ptr(),
            kCFStringEncodingUTF8,
        )
    })?;
    // SAFETY: `s.0` is a valid CFString; returns a +1 CFUUID or null for a malformed string.
    let uuid = CfOwned::new(unsafe { CFUUIDCreateFromString(std::ptr::null(), s.0) })?;
    // SAFETY: `uuid.0` is a valid CFUUID.
    let id = unsafe { CGDisplayGetDisplayIDFromUUID(uuid.0) };
    (id != 0 && online_display_ids().contains(&id)).then_some(id)
}

fn clamp_u32(v: usize) -> u32 {
    u32::try_from(v).unwrap_or(u32::MAX)
}

fn snapshot_of(
    display_uuid: &str,
    mode: CGDisplayModeRef,
    orientation_deg: u16,
) -> DisplayModeSnapshot {
    // SAFETY: `mode` is a valid, live `CGDisplayModeRef` for the duration of these getters.
    unsafe {
        DisplayModeSnapshot {
            display_id: display_uuid.to_owned(),
            width: clamp_u32(CGDisplayModeGetWidth(mode)),
            height: clamp_u32(CGDisplayModeGetHeight(mode)),
            pixel_width: clamp_u32(CGDisplayModeGetPixelWidth(mode)),
            pixel_height: clamp_u32(CGDisplayModeGetPixelHeight(mode)),
            refresh_rate_milli_hz: DisplayModeSnapshot::from_hz(CGDisplayModeGetRefreshRate(mode)),
            orientation_deg,
        }
    }
}

fn orientation_of(display: CGDirectDisplayID) -> u16 {
    // SAFETY: Read-only query; returns 0 for an invalid display.
    normalize_orientation_deg(unsafe { CGDisplayRotation(display) })
}

/// `CGDisplayCopyAllDisplayModes` including HiDPI duplicate low-resolution modes.
fn copy_all_modes(display: CGDirectDisplayID) -> Option<CfOwned> {
    // SAFETY: Builds a +1 CFDictionary from valid CF constants with the standard CFType
    // callbacks, then copies the display's mode array (+1) before releasing the dictionary.
    unsafe {
        let keys = [kCGDisplayShowDuplicateLowResolutionModes.cast::<c_void>()];
        let values = [kCFBooleanTrue];
        let options = CfOwned::new(CFDictionaryCreate(
            std::ptr::null(),
            keys.as_ptr(),
            values.as_ptr(),
            1,
            (&raw const kCFTypeDictionaryKeyCallBacks).cast(),
            (&raw const kCFTypeDictionaryValueCallBacks).cast(),
        ));
        let options_ptr = options.as_ref().map_or(std::ptr::null(), |o| o.0);
        CfOwned::new(CGDisplayCopyAllDisplayModes(display, options_ptr))
    }
}

fn resolve(display_uuid: &str) -> Result<CGDirectDisplayID, PlatformError> {
    display_id_for_uuid(display_uuid)
        .ok_or_else(|| PlatformError::Unavailable(format!("display {display_uuid} is not online")))
}

/// Native macOS display-mode backend.
#[derive(Debug, Default, Clone, Copy)]
pub struct MacDisplayModeBackend;

impl MacDisplayModeBackend {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl DisplayModeBackend for MacDisplayModeBackend {
    fn current_mode(&self, display_id: &str) -> Result<Option<DisplayModeSnapshot>, PlatformError> {
        let Some(display) = display_id_for_uuid(display_id) else {
            return Ok(None);
        };
        // SAFETY: Returns a +1 mode (or null) for a valid display id.
        let mode = unsafe { CGDisplayCopyDisplayMode(display) };
        if mode.is_null() {
            return Ok(None);
        }
        let mode = ModeOwned(mode);
        Ok(Some(snapshot_of(
            display_id,
            mode.0,
            orientation_of(display),
        )))
    }

    fn available_modes(&self, display_id: &str) -> Result<Vec<DisplayModeSnapshot>, PlatformError> {
        let display = resolve(display_id)?;
        let orientation = orientation_of(display);
        let Some(modes) = copy_all_modes(display) else {
            return Ok(Vec::new());
        };
        // SAFETY: `modes.0` is a live CFArray of `CGDisplayModeRef`s owned by the array; indices
        // are bounded by `CFArrayGetCount`.
        let out = unsafe {
            let count = CFArrayGetCount(modes.0);
            (0..count)
                .map(|i| CFArrayGetValueAtIndex(modes.0, i) as CGDisplayModeRef)
                .filter(|m| !m.is_null())
                .map(|m| snapshot_of(display_id, m, orientation))
                .collect()
        };
        Ok(out)
    }

    fn apply_mode(
        &self,
        display_id: &str,
        target: &DisplayModeSnapshot,
    ) -> Result<DisplayModeSnapshot, PlatformError> {
        let display = resolve(display_id)?;
        let orientation = orientation_of(display);
        let modes = copy_all_modes(display).ok_or_else(|| {
            PlatformError::Unavailable(format!("no display modes for {display_id}"))
        })?;
        let mut wanted = target.clone();
        display_id.clone_into(&mut wanted.display_id);

        // SAFETY: Iterates the live CFArray of borrowed `CGDisplayModeRef`s; the chosen mode is
        // passed to `CGDisplaySetDisplayMode` while `modes` still owns (and retains) it.
        let err = unsafe {
            let count = CFArrayGetCount(modes.0);
            let mut best: Option<(u32, CGDisplayModeRef)> = None;
            for i in 0..count {
                let m = CFArrayGetValueAtIndex(modes.0, i) as CGDisplayModeRef;
                if m.is_null() {
                    continue;
                }
                let snap = snapshot_of(display_id, m, orientation);
                if !wanted.matches_durable(&snap) {
                    continue;
                }
                let diff = snap
                    .refresh_rate_milli_hz
                    .abs_diff(wanted.refresh_rate_milli_hz);
                if best.is_none_or(|(d, _)| diff < d) {
                    best = Some((diff, m));
                }
            }
            let Some((_, mode)) = best else {
                return Err(PlatformError::Unavailable(format!(
                    "no durable display-mode match on {display_id} for {}x{} ({}x{} px) @ {} mHz, {}°",
                    wanted.width,
                    wanted.height,
                    wanted.pixel_width,
                    wanted.pixel_height,
                    wanted.refresh_rate_milli_hz,
                    wanted.orientation_deg
                )));
            };
            CGDisplaySetDisplayMode(display, mode, std::ptr::null())
        };
        if err != 0 {
            return Err(PlatformError::Unavailable(format!(
                "CGDisplaySetDisplayMode failed on {display_id}: {err}"
            )));
        }
        self.current_mode(display_id)?.ok_or_else(|| {
            PlatformError::Unavailable(format!("display {display_id} vanished after mode switch"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn online_displays_round_trip_through_durable_uuid() {
        // Headless CI may have no online display; only assert consistency when one exists.
        for uuid in online_display_uuids() {
            let id = display_id_for_uuid(&uuid).expect("online uuid resolves");
            assert_eq!(display_uuid_for_id(id).as_deref(), Some(uuid.as_str()));
            let backend = MacDisplayModeBackend::new();
            let current = backend.current_mode(&uuid).unwrap().expect("current mode");
            assert_eq!(current.display_id, uuid);
            assert!(matches!(current.orientation_deg, 0 | 90 | 180 | 270));
            let modes = backend.available_modes(&uuid).unwrap();
            assert!(
                modes.is_empty() || modes.iter().any(|m| m.matches_durable(&current)),
                "current mode should be among available modes"
            );
        }
    }

    #[test]
    fn unknown_uuid_is_not_found() {
        let backend = MacDisplayModeBackend::new();
        assert_eq!(
            backend
                .current_mode("00000000-0000-0000-0000-000000000000")
                .unwrap(),
            None
        );
        assert_eq!(backend.current_mode("not-a-uuid").unwrap(), None);
        assert!(backend.available_modes("not-a-uuid").is_err());
    }
}
