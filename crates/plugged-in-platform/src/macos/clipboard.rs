//! Native macOS clipboard provider backed by AppKit `NSPasteboard` (via `objc2`).
//!
//! Derived from Apple's public AppKit / Foundation documentation only:
//! - `NSPasteboard`: `generalPasteboard`, `pasteboardWithUniqueName`, `pasteboardWithName:`,
//!   `name`, `changeCount`, `types`, `dataForType:`, `stringForType:`, `clearContents`,
//!   `setString:forType:`, `writeObjects:`, `readObjectsForClasses:options:`, `releaseGlobally`.
//! - `NSPasteboardItem`: `setData:forType:`, `setString:forType:`.
//! - `NSImage`: `initWithData:` (payload validation).
//! - `NSURL`: `fileURLWithPath:`, `URLWithString:`, `isFileURL`, `path`, `absoluteString`.
//! - Pasteboard types `NSPasteboardTypePNG` (`public.png`), `NSPasteboardTypeFileURL`
//!   (`public.file-url`), `NSPasteboardTypeString` (`public.utf8-plain-text`).
//!
//! Change detection is O(1): `poll_change()` reads `changeCount` and only inspects pasteboard
//! types when it moved. Every offer is bound to the exact `changeCount` it was observed at
//! ([`ClipboardGeneration`]), and reads are revalidated before AND after so a newer copy is
//! never returned for an older offer.

use std::ffi::c_void;
use std::path::{Path, PathBuf};

use objc2::msg_send;
use objc2::rc::{Allocated, Retained, autoreleasepool};
use objc2::runtime::{AnyClass, AnyObject};

use crate::traits::{
    CLIPBOARD_MIME_PNG, CLIPBOARD_MIME_TEXT_UTF8, ClipboardGeneration, ClipboardMeta,
    ClipboardProvider, ClipboardReadError, MAX_CLIPBOARD_PAYLOAD_BYTES, PlatformError,
    check_payload_size, default_staged_name, file_mime_with_name, has_concealed_pasteboard_type,
    is_file_mime, is_image_mime, is_text_mime, materialize_staged_file, mime_essence,
    payload_too_large_error, read_file_capped, remove_staged_file,
};

// Link AppKit (`NSPasteboard`, `NSPasteboardItem`, `NSImage`) and Foundation (`NSString`,
// `NSData`, `NSURL`, `NSArray`) so their classes are registered with the ObjC runtime.
#[link(name = "AppKit", kind = "framework")]
unsafe extern "C" {}
#[link(name = "Foundation", kind = "framework")]
unsafe extern "C" {}

/// `NSPasteboardTypePNG`.
const UTI_PNG: &str = "public.png";
/// `NSPasteboardTypeFileURL`.
const UTI_FILE_URL: &str = "public.file-url";
/// `NSPasteboardTypeString`.
const UTI_UTF8_TEXT: &str = "public.utf8-plain-text";
/// `NSUTF8StringEncoding`.
const NS_UTF8_STRING_ENCODING: usize = 4;

/// Which pasteboard this provider is bound to.
#[derive(Debug)]
enum PasteboardTarget {
    /// The system-wide `+[NSPasteboard generalPasteboard]`.
    General,
    /// A private `+[NSPasteboard pasteboardWithUniqueName]` pasteboard (tests / sandboxes),
    /// re-resolved by name on every call so this provider never holds a non-`Send` ObjC object.
    Unique(String),
}

/// Native `NSPasteboard` clipboard provider with generation-bound reads, zero self-echo, and
/// dual `public.png` + `public.file-url` image materialization.
pub struct MacClipboard {
    target: PasteboardTarget,
    staging_dir: PathBuf,
    /// Last `changeCount` fully inspected by `poll_change()`.
    last_seen_generation: Option<ClipboardGeneration>,
    /// `changeCount` immediately after our own last `write_bytes()` (echo suppression).
    last_self_written_generation: Option<ClipboardGeneration>,
    change_id: u64,
    /// Staged files this provider materialized (removed when replaced, on cleanup, and on drop).
    staged: Vec<PathBuf>,
}

impl Default for MacClipboard {
    fn default() -> Self {
        Self::new()
    }
}

/// Default per-user staging directory (`$TMPDIR` is already per-user on macOS).
fn default_staging_dir() -> PathBuf {
    std::env::temp_dir().join("plugged-in-clipboard")
}

impl MacClipboard {
    /// Provider bound to the system-wide general pasteboard.
    pub fn new() -> Self {
        Self::with_staging_dir(default_staging_dir())
    }

    /// Provider bound to the general pasteboard, staging received files under `staging_dir`.
    pub fn with_staging_dir(staging_dir: impl Into<PathBuf>) -> Self {
        Self {
            target: PasteboardTarget::General,
            staging_dir: staging_dir.into(),
            last_seen_generation: None,
            last_self_written_generation: None,
            change_id: 0,
            staged: Vec::new(),
        }
    }

    /// Provider bound to a fresh private `pasteboardWithUniqueName` pasteboard, so tests can
    /// exercise the real AppKit `NSPasteboard` without touching the user's system clipboard.
    pub fn with_unique_pasteboard(staging_dir: impl Into<PathBuf>) -> Result<Self, PlatformError> {
        let name = autoreleasepool(|_| {
            let cls = class(c"NSPasteboard")?;
            // SAFETY: `+[NSPasteboard pasteboardWithUniqueName]` takes no arguments and returns
            // an autoreleased (non-owning, "no family") `NSPasteboard *`, which `msg_send!`
            // retains into an `Option<Retained<_>>`.
            let pb: Option<Retained<AnyObject>> =
                unsafe { msg_send![cls, pasteboardWithUniqueName] };
            let pb = pb.ok_or_else(|| unavailable("pasteboardWithUniqueName returned nil"))?;
            // SAFETY: `-[NSPasteboard name]` takes no arguments and returns an `NSString *`.
            let name: Option<Retained<AnyObject>> = unsafe { msg_send![&*pb, name] };
            name.as_deref()
                .and_then(ns_string_to_string)
                .ok_or_else(|| unavailable("unique pasteboard has no name"))
        })?;
        let mut cb = Self::with_staging_dir(staging_dir);
        cb.target = PasteboardTarget::Unique(name);
        Ok(cb)
    }

    /// Staging directory for materialized image/file payloads.
    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }

    /// Paths of staged files currently owned by this provider.
    pub fn staged_files(&self) -> &[PathBuf] {
        &self.staged
    }

    fn pasteboard(&self) -> Result<Retained<AnyObject>, PlatformError> {
        let cls = class(c"NSPasteboard")?;
        let pb: Option<Retained<AnyObject>> = match &self.target {
            // SAFETY: `+[NSPasteboard generalPasteboard]` takes no arguments and returns an
            // autoreleased `NSPasteboard *` that `msg_send!` retains.
            PasteboardTarget::General => unsafe { msg_send![cls, generalPasteboard] },
            PasteboardTarget::Unique(name) => {
                let ns_name = ns_string(name)?;
                // SAFETY: `+[NSPasteboard pasteboardWithName:]` takes one `NSString *` argument
                // (a live retained object) and returns an autoreleased `NSPasteboard *`.
                unsafe { msg_send![cls, pasteboardWithName: &*ns_name] }
            }
        };
        pb.ok_or_else(|| unavailable("NSPasteboard unavailable"))
    }

    fn generation_of(pb: &AnyObject) -> ClipboardGeneration {
        // SAFETY: `-[NSPasteboard changeCount]` takes no arguments and returns `NSInteger`.
        let count: isize = unsafe { msg_send![pb, changeCount] };
        ClipboardGeneration(count as u64)
    }

    /// Inspect the current pasteboard contents and pick the best supported offer.
    /// Returns `(mime_type, size_bytes)`.
    fn inspect(pb: &AnyObject) -> Option<(String, usize)> {
        let types = pasteboard_types(pb);
        if has_concealed_pasteboard_type(&types)
            || pasteboard_items_have_concealed_type(pb).unwrap_or(!types.is_empty())
        {
            return None;
        }
        let has = |t: &str| types.iter().any(|x| x == t);
        if has(UTI_PNG)
            && let Some(len) = data_len_for_type(pb, UTI_PNG)
            && len > 0
        {
            return Some((CLIPBOARD_MIME_PNG.into(), len));
        }
        if has(UTI_FILE_URL)
            && let Some(path) = file_url_path(pb)
            && let Ok(meta) = std::fs::metadata(&path)
            && meta.is_file()
        {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            return Some((
                file_mime_with_name(&name),
                usize::try_from(meta.len()).unwrap_or(usize::MAX),
            ));
        }
        if has(UTI_UTF8_TEXT)
            && let Some(text) = string_for_type(pb, UTI_UTF8_TEXT)
            && !text.is_empty()
        {
            return Some((CLIPBOARD_MIME_TEXT_UTF8.into(), text.len()));
        }
        None
    }

    /// Read the current payload for `mime_type` (no generation checks).
    fn read_payload(pb: &AnyObject, mime_type: &str) -> Result<Vec<u8>, ClipboardReadError> {
        if pasteboard_is_concealed(pb) {
            return Err(unavailable("skipping concealed clipboard item").into());
        }
        if is_text_mime(mime_type) {
            let text = string_for_type(pb, UTI_UTF8_TEXT)
                .ok_or_else(|| unavailable("no public.utf8-plain-text on pasteboard"))?;
            check_payload_size(text.len())?;
            return Ok(text.into_bytes());
        }
        if mime_essence(mime_type).eq_ignore_ascii_case(CLIPBOARD_MIME_PNG) {
            let data = data_for_type(pb, UTI_PNG)
                .ok_or_else(|| unavailable("no public.png on pasteboard"))?;
            check_payload_size(data.len())?;
            return Ok(data);
        }
        if is_file_mime(mime_type) {
            if mime_essence(mime_type).eq_ignore_ascii_case(crate::traits::CLIPBOARD_MIME_URI_LIST)
            {
                let url = string_for_type(pb, UTI_FILE_URL)
                    .ok_or_else(|| unavailable("no public.file-url on pasteboard"))?;
                return Ok(format!("{url}\r\n").into_bytes());
            }
            let path = file_url_path(pb)
                .ok_or_else(|| unavailable("no local public.file-url on pasteboard"))?;
            return read_file_capped(&path);
        }
        Err(unavailable(&format!("unsupported clipboard MIME type {mime_type}")).into())
    }

    fn record_self_write(&mut self, pb: &AnyObject, staged: Option<PathBuf>) {
        let generation = Self::generation_of(pb);
        self.last_self_written_generation = Some(generation);
        self.last_seen_generation = Some(generation);
        // The previous staged files are no longer on the pasteboard: remove them now.
        for old in self.staged.drain(..) {
            if staged.as_ref() != Some(&old) {
                remove_staged_file(&old);
            }
        }
        self.staged.extend(staged);
    }

    fn write_text(&mut self, pb: &AnyObject, data: &[u8]) -> Result<(), PlatformError> {
        let text = std::str::from_utf8(data).map_err(|e| {
            PlatformError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        })?;
        let ns_text = ns_string(text)?;
        let ns_type = ns_string(UTI_UTF8_TEXT)?;
        // SAFETY: `-[NSPasteboard clearContents]` takes no arguments and returns `NSInteger`.
        let _: isize = unsafe { msg_send![pb, clearContents] };
        // SAFETY: `-[NSPasteboard setString:forType:]` takes two live `NSString *` arguments
        // and returns `BOOL`.
        let ok: bool = unsafe { msg_send![pb, setString: &*ns_text, forType: &*ns_type] };
        if !ok {
            return Err(unavailable("NSPasteboard setString:forType: failed"));
        }
        self.record_self_write(pb, None);
        Ok(())
    }

    /// Write a staged file `NSURL` (plus optional raw `data` under `data_uti`) as ONE
    /// `NSPasteboardItem`, so readers see both representations of the same item.
    fn write_item(
        &mut self,
        pb: &AnyObject,
        staged: PathBuf,
        data: Option<(&str, &[u8])>,
    ) -> Result<(), PlatformError> {
        let res = (|| {
            let item = new_object(c"NSPasteboardItem")?;
            if let Some((uti, bytes)) = data {
                let ns_data = ns_data(bytes)?;
                let ns_type = ns_string(uti)?;
                // SAFETY: `-[NSPasteboardItem setData:forType:]` takes a live `NSData *` and a
                // live `NSString *` and returns `BOOL`.
                let ok: bool = unsafe { msg_send![&*item, setData: &*ns_data, forType: &*ns_type] };
                if !ok {
                    return Err(unavailable("NSPasteboardItem setData:forType: failed"));
                }
            }
            let url_string = file_url_string(&staged)?;
            let ns_type = ns_string(UTI_FILE_URL)?;
            // SAFETY: `-[NSPasteboardItem setString:forType:]` takes two live `NSString *`
            // arguments and returns `BOOL`.
            let ok: bool =
                unsafe { msg_send![&*item, setString: &*url_string, forType: &*ns_type] };
            if !ok {
                return Err(unavailable("NSPasteboardItem setString:forType: failed"));
            }
            let array_cls = class(c"NSArray")?;
            // SAFETY: `+[NSArray arrayWithObject:]` takes one live object and returns an
            // autoreleased `NSArray *` that `msg_send!` retains.
            let items: Option<Retained<AnyObject>> =
                unsafe { msg_send![array_cls, arrayWithObject: &*item] };
            let items = items.ok_or_else(|| unavailable("NSArray arrayWithObject: failed"))?;
            // SAFETY: `-[NSPasteboard clearContents]` takes no arguments and returns `NSInteger`.
            let _: isize = unsafe { msg_send![pb, clearContents] };
            // SAFETY: `-[NSPasteboard writeObjects:]` takes a live `NSArray *` of objects
            // conforming to `NSPasteboardWriting` (`NSPasteboardItem` does) and returns `BOOL`.
            let ok: bool = unsafe { msg_send![pb, writeObjects: &*items] };
            if !ok {
                return Err(unavailable("NSPasteboard writeObjects: failed"));
            }
            Ok(())
        })();
        match res {
            Ok(()) => {
                self.record_self_write(pb, Some(staged));
                Ok(())
            }
            Err(e) => {
                remove_staged_file(&staged);
                Err(e)
            }
        }
    }

    fn write_image(
        &mut self,
        pb: &AnyObject,
        mime_type: &str,
        data: &[u8],
    ) -> Result<(), PlatformError> {
        if !image_data_is_valid(data)? {
            return Err(PlatformError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("NSImage rejected {mime_type} payload"),
            )));
        }
        let staged =
            materialize_staged_file(&self.staging_dir, &default_staged_name(mime_type), data)?;
        let essence = mime_essence(mime_type).to_ascii_lowercase();
        let data_uti = match essence.as_str() {
            "image/png" => Some(UTI_PNG),
            "image/jpeg" | "image/jpg" => Some("public.jpeg"),
            "image/tiff" => Some("public.tiff"),
            "image/gif" => Some("com.compuserve.gif"),
            "image/heic" => Some("public.heic"),
            _ => None,
        };
        self.write_item(pb, staged, data_uti.map(|uti| (uti, data)))
    }

    fn write_file(
        &mut self,
        pb: &AnyObject,
        mime_type: &str,
        data: &[u8],
    ) -> Result<(), PlatformError> {
        let staged =
            materialize_staged_file(&self.staging_dir, &default_staged_name(mime_type), data)?;
        self.write_item(pb, staged, None)
    }

    /// Test/introspection helper: `public.png` bytes currently on this pasteboard.
    pub fn png_data(&self) -> Option<Vec<u8>> {
        autoreleasepool(|_| data_for_type(&*self.pasteboard().ok()?, UTI_PNG))
    }

    /// Test/introspection helper: local path of the `public.file-url` currently on this pasteboard.
    pub fn file_url(&self) -> Option<PathBuf> {
        autoreleasepool(|_| file_url_path(&*self.pasteboard().ok()?))
    }

    /// Test/introspection helper: number of `NSImage` / `NSURL` objects AppKit can read back via
    /// `readObjectsForClasses:options:` (proves both representations are natively consumable).
    pub fn readable_object_counts(&self) -> (usize, usize) {
        autoreleasepool(|_| {
            let Ok(pb) = self.pasteboard() else {
                return (0, 0);
            };
            (
                read_objects_count(&pb, c"NSImage"),
                read_objects_count(&pb, c"NSURL"),
            )
        })
    }
}

impl ClipboardProvider for MacClipboard {
    fn poll_change(&mut self) -> Option<ClipboardMeta> {
        autoreleasepool(|_| {
            let pb = self.pasteboard().ok()?;
            let generation = Self::generation_of(&pb);
            if self.last_seen_generation == Some(generation) {
                return None;
            }
            if self.last_self_written_generation == Some(generation) {
                self.last_seen_generation = Some(generation);
                return None;
            }
            let offer = Self::inspect(&pb);
            if Self::generation_of(&pb) != generation {
                // Mutated mid-inspection: leave unseen so the next poll re-inspects cleanly.
                return None;
            }
            self.last_seen_generation = Some(generation);
            let (mime_type, size) = offer?;
            if size > MAX_CLIPBOARD_PAYLOAD_BYTES {
                return None;
            }
            self.change_id += 1;
            Some(ClipboardMeta {
                change_id: self.change_id,
                mime_type,
                size_bytes: size as u64,
                generation,
            })
        })
    }

    fn read_bytes(&mut self, mime_type: &str) -> Result<Vec<u8>, PlatformError> {
        autoreleasepool(|_| {
            let pb = self.pasteboard()?;
            let gen_before = Self::generation_of(&pb);
            let bytes = Self::read_payload(&pb, mime_type).map_err(PlatformError::from)?;
            let gen_after = Self::generation_of(&pb);
            if gen_after != gen_before {
                return Err(unavailable("clipboard changed during read"));
            }
            Ok(bytes)
        })
    }

    fn write_bytes(&mut self, mime_type: &str, data: &[u8]) -> Result<(), PlatformError> {
        if data.len() > MAX_CLIPBOARD_PAYLOAD_BYTES {
            return Err(payload_too_large_error(data.len()));
        }
        autoreleasepool(|_| {
            let pb = self.pasteboard()?;
            if is_text_mime(mime_type) {
                self.write_text(&pb, data)
            } else if is_image_mime(mime_type) {
                self.write_image(&pb, mime_type, data)
            } else if is_file_mime(mime_type) {
                self.write_file(&pb, mime_type, data)
            } else {
                Err(unavailable(&format!(
                    "unsupported clipboard MIME type {mime_type}"
                )))
            }
        })
    }

    fn current_generation(&mut self) -> ClipboardGeneration {
        autoreleasepool(|_| {
            self.pasteboard()
                .map(|pb| Self::generation_of(&pb))
                .unwrap_or_default()
        })
    }

    fn read_bytes_for_generation(
        &mut self,
        mime_type: &str,
        expected: ClipboardGeneration,
    ) -> Result<Vec<u8>, ClipboardReadError> {
        autoreleasepool(|_| {
            let pb = self.pasteboard()?;
            let gen_before = Self::generation_of(&pb);
            if gen_before != expected {
                return Err(ClipboardReadError::StaleGeneration {
                    expected,
                    observed: gen_before,
                });
            }
            let bytes = Self::read_payload(&pb, mime_type)?;
            check_payload_size(bytes.len())?;
            let gen_after = Self::generation_of(&pb);
            if gen_after != expected {
                return Err(ClipboardReadError::StaleGeneration {
                    expected,
                    observed: gen_after,
                });
            }
            Ok(bytes)
        })
    }

    fn cleanup_staged_files(&mut self) {
        for path in self.staged.drain(..) {
            remove_staged_file(&path);
        }
    }
}

impl Drop for MacClipboard {
    fn drop(&mut self) {
        self.cleanup_staged_files();
        if let PasteboardTarget::Unique(_) = self.target {
            autoreleasepool(|_| {
                if let Ok(pb) = self.pasteboard() {
                    // SAFETY: `-[NSPasteboard releaseGlobally]` takes no arguments, returns
                    // `void`, and releases the private unique pasteboard's server resources.
                    let _: () = unsafe { msg_send![&*pb, releaseGlobally] };
                }
            });
        }
    }
}

fn unavailable(msg: &str) -> PlatformError {
    PlatformError::Unavailable(msg.to_string())
}

fn class(name: &std::ffi::CStr) -> Result<&'static AnyClass, PlatformError> {
    AnyClass::get(name).ok_or_else(|| unavailable(&format!("Objective-C class {name:?} not found")))
}

/// `[[Class alloc] init]`.
fn new_object(name: &std::ffi::CStr) -> Result<Retained<AnyObject>, PlatformError> {
    let cls = class(name)?;
    // SAFETY: `+new` is the documented `[[cls alloc] init]` shorthand on every `NSObject`
    // subclass; it takes no arguments and returns an owned (+1, "new" family) object.
    let obj: Option<Retained<AnyObject>> = unsafe { msg_send![cls, new] };
    obj.ok_or_else(|| unavailable(&format!("[{name:?} new] returned nil")))
}

/// Create an `NSString` from UTF-8 (`-initWithBytes:length:encoding:`, NUL-safe).
fn ns_string(s: &str) -> Result<Retained<AnyObject>, PlatformError> {
    let cls = class(c"NSString")?;
    // SAFETY: `+[NSString alloc]` takes no arguments and returns an uninitialized instance.
    let alloc: Allocated<AnyObject> = unsafe { msg_send![cls, alloc] };
    // SAFETY: `-[NSString initWithBytes:length:encoding:]` reads exactly `len` bytes from the
    // valid `s` buffer (borrowed for the call), copies them, and consumes the `alloc`ed receiver.
    let out: Option<Retained<AnyObject>> = unsafe {
        msg_send![
            alloc,
            initWithBytes: s.as_ptr().cast::<c_void>(),
            length: s.len(),
            encoding: NS_UTF8_STRING_ENCODING
        ]
    };
    out.ok_or_else(|| unavailable("NSString initWithBytes failed"))
}

/// Copy an `NSString` into a Rust `String` via `dataUsingEncoding:` (NUL-safe).
fn ns_string_to_string(s: &AnyObject) -> Option<String> {
    // SAFETY: `-[NSString dataUsingEncoding:]` takes an `NSStringEncoding` (`NSUInteger`) and
    // returns an autoreleased `NSData *` (or nil) that `msg_send!` retains.
    let data: Option<Retained<AnyObject>> =
        unsafe { msg_send![s, dataUsingEncoding: NS_UTF8_STRING_ENCODING] };
    String::from_utf8(ns_data_to_vec(&*data?)).ok()
}

/// Create an `NSData` copy of `bytes`.
fn ns_data(bytes: &[u8]) -> Result<Retained<AnyObject>, PlatformError> {
    let cls = class(c"NSData")?;
    // SAFETY: `+[NSData dataWithBytes:length:]` copies exactly `len` bytes from the valid
    // `bytes` buffer (borrowed for the call) and returns an autoreleased `NSData *`.
    let out: Option<Retained<AnyObject>> = unsafe {
        msg_send![cls, dataWithBytes: bytes.as_ptr().cast::<c_void>(), length: bytes.len()]
    };
    out.ok_or_else(|| unavailable("NSData dataWithBytes failed"))
}

/// Copy an `NSData` into a `Vec<u8>`.
fn ns_data_to_vec(data: &AnyObject) -> Vec<u8> {
    // SAFETY: `-[NSData length]` takes no arguments and returns `NSUInteger`.
    let len: usize = unsafe { msg_send![data, length] };
    if len == 0 {
        return Vec::new();
    }
    // SAFETY: `-[NSData bytes]` takes no arguments and returns a read-only pointer to the
    // object's `length` contiguous bytes.
    let ptr: *const c_void = unsafe { msg_send![data, bytes] };
    if ptr.is_null() {
        return Vec::new();
    }
    // SAFETY: `ptr` points to `len` initialized bytes owned by `data`, which is borrowed (and
    // therefore alive and unmutated, `NSData` being immutable) for the whole copy below.
    unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) }.to_vec()
}

fn ns_string_array_to_vec(arr: &AnyObject) -> Vec<String> {
    // SAFETY: `-[NSArray count]` takes no arguments and returns `NSUInteger`.
    let count: usize = unsafe { msg_send![arr, count] };
    (0..count)
        .filter_map(|i| {
            // SAFETY: `i < count`, so `-[NSArray objectAtIndex:]` returns a valid element.
            let t: Option<Retained<AnyObject>> = unsafe { msg_send![arr, objectAtIndex: i] };
            ns_string_to_string(&*t?)
        })
        .collect()
}

fn pasteboard_types(pb: &AnyObject) -> Vec<String> {
    // SAFETY: `-[NSPasteboard types]` takes no arguments and returns an `NSArray<NSString *> *`
    // (or nil) that `msg_send!` retains.
    let types: Option<Retained<AnyObject>> = unsafe { msg_send![pb, types] };
    types.map_or_else(Vec::new, |arr| ns_string_array_to_vec(&arr))
}

fn pasteboard_items_have_concealed_type(pb: &AnyObject) -> Option<bool> {
    // SAFETY: `-[NSPasteboard pasteboardItems]` takes no arguments and returns an
    // `NSArray<NSPasteboardItem *> *` (or nil on error) that `msg_send!` retains.
    let items: Option<Retained<AnyObject>> = unsafe { msg_send![pb, pasteboardItems] };
    let items = items?;
    // SAFETY: `-[NSArray count]` takes no arguments and returns `NSUInteger`.
    let count: usize = unsafe { msg_send![&*items, count] };
    for i in 0..count {
        // SAFETY: `i < count`, so `-[NSArray objectAtIndex:]` returns a valid element.
        let item: Option<Retained<AnyObject>> = unsafe { msg_send![&*items, objectAtIndex: i] };
        let item = item?;
        // SAFETY: `-[NSPasteboardItem types]` takes no arguments and returns an
        // `NSArray<NSPasteboardType> *` (or nil) that `msg_send!` retains.
        let item_types: Option<Retained<AnyObject>> = unsafe { msg_send![&*item, types] };
        if let Some(item_types) = item_types
            && has_concealed_pasteboard_type(&ns_string_array_to_vec(&item_types))
        {
            return Some(true);
        }
    }
    Some(false)
}

fn pasteboard_is_concealed(pb: &AnyObject) -> bool {
    let types = pasteboard_types(pb);
    has_concealed_pasteboard_type(&types)
        || pasteboard_items_have_concealed_type(pb).unwrap_or(!types.is_empty())
}

fn data_for_type(pb: &AnyObject, uti: &str) -> Option<Vec<u8>> {
    let ns_type = ns_string(uti).ok()?;
    // SAFETY: `-[NSPasteboard dataForType:]` takes a live `NSString *` and returns an
    // autoreleased `NSData *` (or nil) that `msg_send!` retains.
    let data: Option<Retained<AnyObject>> = unsafe { msg_send![pb, dataForType: &*ns_type] };
    Some(ns_data_to_vec(&*data?))
}

fn data_len_for_type(pb: &AnyObject, uti: &str) -> Option<usize> {
    let ns_type = ns_string(uti).ok()?;
    // SAFETY: as in `data_for_type`.
    let data: Option<Retained<AnyObject>> = unsafe { msg_send![pb, dataForType: &*ns_type] };
    // SAFETY: `-[NSData length]` takes no arguments and returns `NSUInteger`.
    Some(unsafe { msg_send![&*data?, length] })
}

fn string_for_type(pb: &AnyObject, uti: &str) -> Option<String> {
    let ns_type = ns_string(uti).ok()?;
    // SAFETY: `-[NSPasteboard stringForType:]` takes a live `NSString *` and returns an
    // autoreleased `NSString *` (or nil) that `msg_send!` retains.
    let s: Option<Retained<AnyObject>> = unsafe { msg_send![pb, stringForType: &*ns_type] };
    ns_string_to_string(&*s?)
}

/// Resolve the pasteboard's `public.file-url` to a local filesystem path (file URLs only).
fn file_url_path(pb: &AnyObject) -> Option<PathBuf> {
    let url_string = string_for_type(pb, UTI_FILE_URL)?;
    let ns_url_string = ns_string(&url_string).ok()?;
    let cls = class(c"NSURL").ok()?;
    // SAFETY: `+[NSURL URLWithString:]` takes a live `NSString *` and returns an autoreleased
    // `NSURL *` (or nil for malformed input) that `msg_send!` retains.
    let url: Option<Retained<AnyObject>> =
        unsafe { msg_send![cls, URLWithString: &*ns_url_string] };
    let url = url?;
    // SAFETY: `-[NSURL isFileURL]` takes no arguments and returns `BOOL`.
    let is_file: bool = unsafe { msg_send![&*url, isFileURL] };
    if !is_file {
        return None;
    }
    // SAFETY: `-[NSURL path]` takes no arguments and returns an `NSString *` (or nil).
    let path: Option<Retained<AnyObject>> = unsafe { msg_send![&*url, path] };
    ns_string_to_string(&*path?).map(PathBuf::from)
}

/// `NSURL.fileURLWithPath:` -> `absoluteString` (percent-encoded `file://` URL string).
fn file_url_string(path: &Path) -> Result<Retained<AnyObject>, PlatformError> {
    let path_str = path
        .to_str()
        .ok_or_else(|| unavailable("staged path is not valid UTF-8"))?;
    let ns_path = ns_string(path_str)?;
    let cls = class(c"NSURL")?;
    // SAFETY: `+[NSURL fileURLWithPath:]` takes a live `NSString *` and returns an autoreleased
    // `NSURL *` that `msg_send!` retains.
    let url: Option<Retained<AnyObject>> = unsafe { msg_send![cls, fileURLWithPath: &*ns_path] };
    let url = url.ok_or_else(|| unavailable("NSURL fileURLWithPath: failed"))?;
    // SAFETY: `-[NSURL absoluteString]` takes no arguments and returns an `NSString *`.
    let s: Option<Retained<AnyObject>> = unsafe { msg_send![&*url, absoluteString] };
    s.ok_or_else(|| unavailable("NSURL absoluteString failed"))
}

/// Validate image bytes by decoding them with `-[NSImage initWithData:]`.
fn image_data_is_valid(data: &[u8]) -> Result<bool, PlatformError> {
    let ns_data = ns_data(data)?;
    let cls = class(c"NSImage")?;
    // SAFETY: `+[NSImage alloc]` takes no arguments and returns an uninitialized instance.
    let alloc: Allocated<AnyObject> = unsafe { msg_send![cls, alloc] };
    // SAFETY: `-[NSImage initWithData:]` takes a live `NSData *`, consumes the `alloc`ed
    // receiver, and returns an owned `NSImage *` or nil if the data is not a decodable image.
    let image: Option<Retained<AnyObject>> = unsafe { msg_send![alloc, initWithData: &*ns_data] };
    Ok(image.is_some())
}

/// Count objects of `class_name` AppKit can read back via `readObjectsForClasses:options:`.
fn read_objects_count(pb: &AnyObject, class_name: &std::ffi::CStr) -> usize {
    let (Ok(cls), Ok(array_cls)) = (class(class_name), class(c"NSArray")) else {
        return 0;
    };
    // A class object is itself a valid Objective-C object (`id`), as `readObjectsForClasses:`
    // expects an array of class objects.
    let cls_obj: *const AnyObject = std::ptr::from_ref(cls).cast();
    // SAFETY: `+[NSArray arrayWithObject:]` takes one live, non-nil object (`cls_obj` is a
    // `'static` registered class object) and returns an autoreleased `NSArray *` that
    // `msg_send!` retains.
    let classes: Option<Retained<AnyObject>> =
        unsafe { msg_send![array_cls, arrayWithObject: cls_obj] };
    let Some(classes) = classes else {
        return 0;
    };
    let no_options: Option<&AnyObject> = None;
    // SAFETY: `-[NSPasteboard readObjectsForClasses:options:]` takes a live `NSArray<Class> *`
    // and a nullable `NSDictionary *` and returns an autoreleased `NSArray *` (or nil).
    let objs: Option<Retained<AnyObject>> =
        unsafe { msg_send![pb, readObjectsForClasses: &*classes, options: no_options] };
    let Some(objs) = objs else {
        return 0;
    };
    // SAFETY: `-[NSArray count]` takes no arguments and returns `NSUInteger`.
    unsafe { msg_send![&*objs, count] }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::clipboard_tests::TestDir;
    use crate::traits::file_name_from_mime;

    /// Minimal valid 1x1 RGBA PNG (generated from the PNG spec: signature, IHDR, IDAT, IEND).
    const PNG_1X1: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F,
        0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0xF8,
        0xCF, 0xC0, 0xF0, 0x1F, 0x00, 0x05, 0x00, 0x01, 0xFF, 0x89, 0x99, 0x3D, 0x1D, 0x00, 0x00,
        0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];

    fn unique(tag: &str) -> (TestDir, MacClipboard) {
        let dir = TestDir::new(tag);
        let cb = MacClipboard::with_unique_pasteboard(dir.0.clone()).expect("unique NSPasteboard");
        (dir, cb)
    }

    /// Simulate an external app copying `text` onto the pasteboard (bypasses our echo tracking).
    fn external_copy_text(cb: &MacClipboard, text: &str) {
        autoreleasepool(|_| {
            let pb = cb.pasteboard().unwrap();
            let ns_text = ns_string(text).unwrap();
            let ns_type = ns_string(UTI_UTF8_TEXT).unwrap();
            // SAFETY: see `write_text`.
            let _: isize = unsafe { msg_send![&*pb, clearContents] };
            // SAFETY: see `write_text`.
            let ok: bool = unsafe { msg_send![&*pb, setString: &*ns_text, forType: &*ns_type] };
            assert!(ok);
        });
    }

    #[test]
    fn clipboard_macos_copy_a_offer_a_copy_b_request_a_never_returns_b() {
        let (_dir, mut cb) = unique("stale");
        external_copy_text(&cb, "secret-A");
        let offer_a = cb.poll_change().expect("offer A");
        assert_eq!(offer_a.mime_type, CLIPBOARD_MIME_TEXT_UTF8);
        assert_eq!(offer_a.size_bytes, 8);
        assert_eq!(offer_a.generation, cb.current_generation());

        // Matching generation reads A.
        assert_eq!(
            cb.read_bytes_for_generation(&offer_a.mime_type, offer_a.generation)
                .unwrap(),
            b"secret-A"
        );

        external_copy_text(&cb, "secret-B");
        let err = cb
            .read_bytes_for_generation(&offer_a.mime_type, offer_a.generation)
            .unwrap_err();
        match err {
            ClipboardReadError::StaleGeneration { expected, observed } => {
                assert_eq!(expected, offer_a.generation);
                assert!(observed > expected);
            }
            other => panic!("expected StaleGeneration, got {other:?}"),
        }
        let offer_b = cb.poll_change().expect("offer B");
        assert!(offer_b.generation > offer_a.generation);
        assert_eq!(
            cb.read_bytes_for_generation(&offer_b.mime_type, offer_b.generation)
                .unwrap(),
            b"secret-B"
        );
    }

    #[test]
    fn clipboard_macos_poll_is_o1_when_unchanged() {
        let (_dir, mut cb) = unique("unchanged");
        assert!(
            cb.poll_change().is_none(),
            "empty unique pasteboard has no offer"
        );
        external_copy_text(&cb, "hello");
        assert!(cb.poll_change().is_some());
        assert!(cb.poll_change().is_none());
        assert!(cb.poll_change().is_none());
    }

    #[test]
    fn clipboard_macos_text_write_has_zero_self_echo() {
        let (_dir, mut cb) = unique("text");
        cb.write_bytes(CLIPBOARD_MIME_TEXT_UTF8, "héllo\u{0}wörld".as_bytes())
            .unwrap();
        assert!(cb.poll_change().is_none(), "own write must never echo");
        let generation = cb.current_generation();
        assert_eq!(
            cb.read_bytes_for_generation(CLIPBOARD_MIME_TEXT_UTF8, generation)
                .unwrap(),
            "héllo\u{0}wörld".as_bytes()
        );
        assert!(
            cb.write_bytes(CLIPBOARD_MIME_TEXT_UTF8, &[0xFF, 0xFE])
                .is_err()
        );
    }

    #[test]
    fn clipboard_macos_png_write_stages_private_file_and_dual_nsimage_nsurl() {
        let (dir, mut cb) = unique("png");
        cb.write_bytes(CLIPBOARD_MIME_PNG, PNG_1X1).unwrap();

        // Zero self-echo.
        assert!(cb.poll_change().is_none(), "own PNG write must never echo");

        // Private 0o600 staged file inside the 0o700 staging dir.
        let staged = cb.staged_files().to_vec();
        assert_eq!(staged.len(), 1);
        let path = &staged[0];
        assert_eq!(path.parent().unwrap(), dir.0.as_path());
        assert_eq!(std::fs::read(path).unwrap(), PNG_1X1);
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let dmode = std::fs::metadata(&dir.0).unwrap().permissions().mode() & 0o777;
            assert_eq!(dmode, 0o700);
        }

        // BOTH public.png data AND public.file-url on the real NSPasteboard.
        assert_eq!(cb.png_data().as_deref(), Some(PNG_1X1));
        let url_path = cb.file_url().expect("public.file-url");
        assert_eq!(
            std::fs::canonicalize(&url_path).unwrap(),
            std::fs::canonicalize(path).unwrap()
        );
        let (images, urls) = cb.readable_object_counts();
        assert!(images >= 1, "NSImage must be readable from pasteboard");
        assert!(urls >= 1, "NSURL must be readable from pasteboard");

        // Generation-bound PNG read returns the exact bytes.
        let generation = cb.current_generation();
        assert_eq!(
            cb.read_bytes_for_generation(CLIPBOARD_MIME_PNG, generation)
                .unwrap(),
            PNG_1X1
        );

        // Cleanup removes the staged file.
        cb.cleanup_staged_files();
        assert!(!path.exists());
    }

    #[test]
    fn clipboard_macos_png_offer_from_external_copy() {
        let (_dir, mut writer) = unique("png-offer");
        writer.write_bytes(CLIPBOARD_MIME_PNG, PNG_1X1).unwrap();
        // A second provider on the same pasteboard sees it as an external change.
        let PasteboardTarget::Unique(name) = &writer.target else {
            unreachable!()
        };
        let reader_dir = TestDir::new("png-offer-reader");
        let mut reader = MacClipboard::with_staging_dir(reader_dir.0.clone());
        reader.target = PasteboardTarget::Unique(name.clone());
        let meta = reader.poll_change().expect("png offer");
        assert_eq!(meta.mime_type, CLIPBOARD_MIME_PNG);
        assert_eq!(meta.size_bytes, PNG_1X1.len() as u64);
        assert_eq!(
            reader
                .read_bytes_for_generation(&meta.mime_type, meta.generation)
                .unwrap(),
            PNG_1X1
        );
        // Only `writer` owns (and `releaseGlobally`s) the unique pasteboard.
        reader.target = PasteboardTarget::General;
        drop(reader);
    }

    #[test]
    fn clipboard_macos_invalid_image_is_rejected_without_leftover_files() {
        let (dir, mut cb) = unique("badpng");
        assert!(cb.write_bytes(CLIPBOARD_MIME_PNG, b"not a png").is_err());
        assert!(cb.staged_files().is_empty());
        assert!(!dir.0.exists() || std::fs::read_dir(&dir.0).unwrap().next().is_none());
    }

    #[test]
    fn clipboard_macos_file_round_trip_and_replacement_cleanup() {
        let (dir, mut cb) = unique("file");
        let mime = file_mime_with_name("../../notes.txt");
        cb.write_bytes(&mime, b"file-body-1").unwrap();
        assert!(cb.poll_change().is_none(), "own file write must never echo");
        let first = cb.staged_files()[0].clone();
        assert_eq!(first.file_name().unwrap(), "notes.txt");
        assert_eq!(first.parent().unwrap(), dir.0.as_path());

        // A second provider observing the same pasteboard offers it as a local file.
        let PasteboardTarget::Unique(name) = &cb.target else {
            unreachable!()
        };
        let mut observer = MacClipboard::with_staging_dir(dir.0.join("observer"));
        observer.target = PasteboardTarget::Unique(name.clone());
        let meta = observer.poll_change().expect("file offer");
        assert!(is_file_mime(&meta.mime_type));
        assert_eq!(
            file_name_from_mime(&meta.mime_type).as_deref(),
            Some("notes.txt")
        );
        assert_eq!(
            observer
                .read_bytes_for_generation(&meta.mime_type, meta.generation)
                .unwrap(),
            b"file-body-1"
        );
        observer.target = PasteboardTarget::General;
        drop(observer);

        // Writing a replacement removes the previous staged file (no longer on the pasteboard).
        cb.write_bytes(&mime, b"file-body-2").unwrap();
        assert!(!first.exists());
        assert_eq!(cb.staged_files().len(), 1);
        drop(cb);
        assert!(
            std::fs::read_dir(&dir.0).unwrap().next().is_none(),
            "drop cleans staged files"
        );
    }

    #[test]
    fn clipboard_macos_rejects_payloads_over_32_mib() {
        let (dir, mut cb) = unique("oversize");
        let big = vec![b'x'; MAX_CLIPBOARD_PAYLOAD_BYTES + 1];
        assert!(cb.write_bytes(CLIPBOARD_MIME_TEXT_UTF8, &big).is_err());
        assert!(cb.write_bytes(CLIPBOARD_MIME_PNG, &big).is_err());

        // Oversized local file on the pasteboard: not offered, and reads are refused.
        std::fs::create_dir_all(&dir.0).unwrap();
        let big_path = dir.0.join("big.bin");
        let f = std::fs::File::create(&big_path).unwrap();
        f.set_len(MAX_CLIPBOARD_PAYLOAD_BYTES as u64 + 1).unwrap();
        let staged = dir.0.join("small.bin");
        std::fs::write(&staged, b"x").unwrap();
        autoreleasepool(|_| {
            let pb = cb.pasteboard().unwrap();
            let item = new_object(c"NSPasteboardItem").unwrap();
            let url = file_url_string(&big_path).unwrap();
            let ty = ns_string(UTI_FILE_URL).unwrap();
            // SAFETY: see `write_item`.
            let ok: bool = unsafe { msg_send![&*item, setString: &*url, forType: &*ty] };
            assert!(ok);
            let array_cls = class(c"NSArray").unwrap();
            // SAFETY: see `write_item`.
            let items: Retained<AnyObject> =
                unsafe { msg_send![array_cls, arrayWithObject: &*item] };
            // SAFETY: see `write_item`.
            let _: isize = unsafe { msg_send![&*pb, clearContents] };
            // SAFETY: see `write_item`.
            let ok: bool = unsafe { msg_send![&*pb, writeObjects: &*items] };
            assert!(ok);
        });
        assert!(
            cb.poll_change().is_none(),
            "oversized file must not be offered"
        );
        let generation = cb.current_generation();
        let mime = file_mime_with_name("big.bin");
        assert!(matches!(
            cb.read_bytes_for_generation(&mime, generation),
            Err(ClipboardReadError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn clipboard_macos_skips_all_concealed_and_transient_markers() {
        use crate::traits::CONCEALED_PASTEBOARD_UTIS;

        let (_dir, mut cb) = unique("concealed");
        for marker in CONCEALED_PASTEBOARD_UTIS {
            autoreleasepool(|_| {
                let pb = cb.pasteboard().unwrap();
                let ns_text = ns_string("super-secret").unwrap();
                let ns_text_type = ns_string(UTI_UTF8_TEXT).unwrap();
                let ns_empty = ns_data(&[]).unwrap();
                let ns_marker = ns_string(marker).unwrap();
                if marker.contains(' ') {
                    // Legacy non-UTI pasteboard type strings (such as "Pasteboard generator type")
                    // are rejected by `NSPasteboardItem`; legacy macOS apps write them via
                    // `declareTypes:owner:`.
                    let types = new_object(c"NSMutableArray").unwrap();
                    // SAFETY: `-[NSMutableArray addObject:]` takes a live `NSObject *`.
                    let _: () = unsafe { msg_send![&*types, addObject: &*ns_text_type] };
                    // SAFETY: `-[NSMutableArray addObject:]` takes a live `NSObject *`.
                    let _: () = unsafe { msg_send![&*types, addObject: &*ns_marker] };
                    let nil_owner: *const AnyObject = std::ptr::null();
                    // SAFETY: `-[NSPasteboard declareTypes:owner:]` accepts an `NSArray<NSString *>`
                    // and a nullable owner pointer.
                    let _: isize =
                        unsafe { msg_send![&*pb, declareTypes: &*types, owner: nil_owner] };
                    // SAFETY: `setString:forType:` and `setData:forType:` take live Foundation objects.
                    let ok_text: bool =
                        unsafe { msg_send![&*pb, setString: &*ns_text, forType: &*ns_text_type] };
                    assert!(ok_text);
                    // SAFETY: see above.
                    let ok_marker: bool =
                        unsafe { msg_send![&*pb, setData: &*ns_empty, forType: &*ns_marker] };
                    assert!(ok_marker);
                } else {
                    let item = new_object(c"NSPasteboardItem").unwrap();
                    // SAFETY: see `write_item`.
                    let ok: bool =
                        unsafe { msg_send![&*item, setString: &*ns_text, forType: &*ns_text_type] };
                    assert!(ok);
                    // SAFETY: see `write_item`.
                    let ok: bool =
                        unsafe { msg_send![&*item, setData: &*ns_empty, forType: &*ns_marker] };
                    assert!(ok);
                    let array_cls = class(c"NSArray").unwrap();
                    // SAFETY: see `write_item`.
                    let items: Retained<AnyObject> =
                        unsafe { msg_send![array_cls, arrayWithObject: &*item] };
                    // SAFETY: see `write_item`.
                    let _: isize = unsafe { msg_send![&*pb, clearContents] };
                    // SAFETY: see `write_item`.
                    let ok: bool = unsafe { msg_send![&*pb, writeObjects: &*items] };
                    assert!(ok);
                }
            });
            assert!(
                cb.poll_change().is_none(),
                "concealed marker {marker} must not be offered"
            );
            let generation = cb.current_generation();
            assert!(
                cb.read_bytes_for_generation(CLIPBOARD_MIME_TEXT_UTF8, generation)
                    .is_err(),
                "concealed marker {marker} must be refused on generation-bound read"
            );
            assert!(
                cb.read_bytes(CLIPBOARD_MIME_TEXT_UTF8).is_err(),
                "concealed marker {marker} must be refused on direct read"
            );
        }

        // Subsequent ordinary copy without markers is offered and readable again.
        external_copy_text(&cb, "ordinary-text");
        let meta = cb.poll_change().expect("ordinary copy after secret");
        assert_eq!(
            cb.read_bytes_for_generation(&meta.mime_type, meta.generation)
                .unwrap(),
            b"ordinary-text"
        );
    }

    #[test]
    fn clipboard_macos_skips_secondary_item_carrying_concealed_marker() {
        let (_dir, mut cb) = unique("concealed-multi");
        autoreleasepool(|_| {
            let pb = cb.pasteboard().unwrap();
            let text_item = new_object(c"NSPasteboardItem").unwrap();
            let ns_text = ns_string("multi-item-secret").unwrap();
            let ns_text_type = ns_string(UTI_UTF8_TEXT).unwrap();
            // SAFETY: see `write_item`.
            let ok: bool =
                unsafe { msg_send![&*text_item, setString: &*ns_text, forType: &*ns_text_type] };
            assert!(ok);

            let marker_item = new_object(c"NSPasteboardItem").unwrap();
            let ns_empty = ns_data(&[]).unwrap();
            let ns_marker = ns_string("org.nspasteboard.ConcealedType").unwrap();
            // SAFETY: see `write_item`.
            let ok: bool =
                unsafe { msg_send![&*marker_item, setData: &*ns_empty, forType: &*ns_marker] };
            assert!(ok);

            let arr = new_object(c"NSMutableArray").unwrap();
            // SAFETY: `-[NSMutableArray addObject:]` takes one live non-nil object.
            let _: () = unsafe { msg_send![&*arr, addObject: &*text_item] };
            // SAFETY: `-[NSMutableArray addObject:]` takes one live non-nil object.
            let _: () = unsafe { msg_send![&*arr, addObject: &*marker_item] };
            // SAFETY: see `write_item`.
            let _: isize = unsafe { msg_send![&*pb, clearContents] };
            // SAFETY: see `write_item`.
            let ok: bool = unsafe { msg_send![&*pb, writeObjects: &*arr] };
            assert!(ok);
        });
        assert!(cb.poll_change().is_none());
        let generation = cb.current_generation();
        assert!(
            cb.read_bytes_for_generation(CLIPBOARD_MIME_TEXT_UTF8, generation)
                .is_err()
        );
    }

    #[test]
    fn clipboard_macos_skips_concealed_png_payload() {
        let (_dir, mut cb) = unique("concealed-png");
        autoreleasepool(|_| {
            let pb = cb.pasteboard().unwrap();
            let item = new_object(c"NSPasteboardItem").unwrap();
            let ns_png = ns_data(PNG_1X1).unwrap();
            let ns_png_type = ns_string(UTI_PNG).unwrap();
            // SAFETY: see `write_item`.
            let ok: bool = unsafe { msg_send![&*item, setData: &*ns_png, forType: &*ns_png_type] };
            assert!(ok);
            let ns_empty = ns_data(&[]).unwrap();
            let ns_marker = ns_string("org.nspasteboard.AutoGeneratedType").unwrap();
            // SAFETY: see `write_item`.
            let ok: bool = unsafe { msg_send![&*item, setData: &*ns_empty, forType: &*ns_marker] };
            assert!(ok);
            let array_cls = class(c"NSArray").unwrap();
            // SAFETY: see `write_item`.
            let items: Retained<AnyObject> =
                unsafe { msg_send![array_cls, arrayWithObject: &*item] };
            // SAFETY: see `write_item`.
            let _: isize = unsafe { msg_send![&*pb, clearContents] };
            // SAFETY: see `write_item`.
            let ok: bool = unsafe { msg_send![&*pb, writeObjects: &*items] };
            assert!(ok);
        });
        assert!(cb.poll_change().is_none());
        let generation = cb.current_generation();
        assert!(
            cb.read_bytes_for_generation(CLIPBOARD_MIME_PNG, generation)
                .is_err()
        );
    }
}
