//! Native macOS unprivileged loopback NFSv3 mount lifecycle and lazy drag/pasteboard helpers.
//!
//! Verified live on macOS 27.3 (see Rung 2 spike):
//! - Unprivileged `/sbin/mount_nfs` against `127.0.0.1:<port>` succeeds in ~17 ms with zero kext,
//!   zero entitlements, zero `.appex`, and zero App Sandbox requirement.
//! - Reading `NSPasteboardNameDrag` defaults to `alwaysAllow` (zero TCC prompt per `NSPasteboard.h`).
//! - Writing `public.file-url` items pointing into the loopback NFSv3 mount keeps `Cmd+C` / `Cmd+V`
//!   lazy until the destination app actually reads bytes from the file (unlike `NSFilePromiseProvider`,
//!   which throws `NSInternalInconsistencyException` outside an active drag delegate callback).

use std::ffi::{CStr, c_void};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use objc2::msg_send;
use objc2::rc::{Allocated, Retained, autoreleasepool};
use objc2::runtime::{AnyClass, AnyObject};

use crate::lazy_fs::LazyRemoteFs;
use crate::nfs_loopback::LoopbackNfsServer;

// Link AppKit (`NSPasteboard`, `NSPasteboardItem`, `NSPasteboardNameDrag`) and Foundation
// (`NSString`, `NSData`, `NSURL`, `NSArray`, `NSMutableArray`).
#[link(name = "AppKit", kind = "framework")]
unsafe extern "C" {
    static NSPasteboardNameDrag: *const AnyObject;
}
#[link(name = "Foundation", kind = "framework")]
unsafe extern "C" {}

/// `NSPasteboardTypeFileURL`.
const UTI_FILE_URL: &str = "public.file-url";
/// `NSUTF8StringEncoding`.
const NS_UTF8_STRING_ENCODING: usize = 4;

/// Active unprivileged macOS loopback NFSv3 mount backed by [`LoopbackNfsServer`].
///
/// Unmounts the kernel volume first and shuts down the loopback RPC server on [`Drop`].
pub struct MacLoopbackNfsMount {
    mount_point: PathBuf,
    server: Option<LoopbackNfsServer>,
    mounted: bool,
}

impl MacLoopbackNfsMount {
    /// Mount `backend` read-only at `mount_point` via unprivileged `/sbin/mount_nfs`.
    ///
    /// Rejects symlink mount points, enforces `0o700` permissions on the mount directory, and
    /// clears any stale NFS mount left at `mount_point` before mounting.
    pub fn mount(mount_point: PathBuf, backend: Arc<dyn LazyRemoteFs>) -> Result<Self, String> {
        if mount_point.as_os_str().is_empty() {
            return Err("mount point path must not be empty".to_string());
        }
        if mount_point.file_name().is_none() {
            return Err(format!(
                "mount point must name a concrete directory: {}",
                mount_point.display()
            ));
        }

        // Refuse symlink leaf before inspecting or touching anything inside it.
        match fs::symlink_metadata(&mount_point) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing to mount onto symlink: {}",
                        mount_point.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "mount point exists and is not a directory: {}",
                        mount_point.display()
                    ));
                }
                Self::cleanup_stale_mount(&mount_point);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if let Some(parent) = mount_point.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent).map_err(|e| {
                        format!(
                            "failed to create parent dir for {}: {e}",
                            mount_point.display()
                        )
                    })?;
                }
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&mount_point)
                    .map_err(|e| {
                        format!("failed to create mount dir {}: {e}", mount_point.display())
                    })?;
            }
            Err(err) => {
                return Err(format!(
                    "failed to inspect mount point {}: {err}",
                    mount_point.display()
                ));
            }
        }

        // Re-verify non-symlink directory and tighten permissions to 0o700.
        let meta = fs::symlink_metadata(&mount_point)
            .map_err(|e| format!("failed to stat mount point {}: {e}", mount_point.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "mount point is not a regular directory: {}",
                mount_point.display()
            ));
        }
        fs::set_permissions(&mount_point, fs::Permissions::from_mode(0o700)).map_err(|e| {
            format!(
                "failed to set 0700 permissions on {}: {e}",
                mount_point.display()
            )
        })?;

        let mut server = LoopbackNfsServer::start_with_owner(backend, meta.uid(), meta.gid())
            .map_err(|e| format!("failed to start loopback NFSv3 server: {e}"))?;
        let port = server.port();
        let options = format!(
            "nolocks,vers=3,tcp,soft,retrans=2,timeo=5,port={port},mountport={port},rdonly,nobrowse,deadtimeout=5"
        );

        let output = Command::new("/sbin/mount_nfs")
            .arg("-o")
            .arg(&options)
            .arg("127.0.0.1:/")
            .arg(&mount_point)
            .output()
            .map_err(|e| {
                server.shutdown();
                format!("failed to invoke /sbin/mount_nfs: {e}")
            })?;

        if !output.status.success() {
            server.shutdown();
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "/sbin/mount_nfs failed (status {}): {}",
                output.status,
                stderr.trim()
            ));
        }

        Ok(Self {
            mount_point,
            server: Some(server),
            mounted: true,
        })
    }

    /// Force-unmount `mount_point` only if it currently appears as an active NFS mount in
    /// `/sbin/mount`.
    pub fn cleanup_stale_mount(mount_point: &Path) {
        if !is_active_nfs_mount(mount_point) {
            return;
        }
        let umount_ok = run_command_captured(
            "/sbin/umount",
            &[std::ffi::OsStr::new("-f"), mount_point.as_os_str()],
        )
        .is_ok();
        if !umount_ok {
            let _ = run_command_captured(
                "/usr/sbin/diskutil",
                &[
                    std::ffi::OsStr::new("unmount"),
                    std::ffi::OsStr::new("force"),
                    mount_point.as_os_str(),
                ],
            );
        }
    }

    /// Local directory path where the virtual filesystem is mounted.
    #[must_use]
    pub fn mount_point(&self) -> &Path {
        &self.mount_point
    }

    /// Loopback TCP port of the backing NFSv3 server (`0` after unmount).
    #[must_use]
    pub fn port(&self) -> u16 {
        self.server.as_ref().map_or(0, LoopbackNfsServer::port)
    }

    /// Cleanly unmount the volume and shut down the loopback RPC server. Idempotent.
    ///
    /// If all unmount commands fail, preserves retryable state (`mounted == true`, backing
    /// server left running, mount directory retained) and returns `Err(...)`.
    pub fn unmount(&mut self) -> Result<(), String> {
        let mut server = self.server.take();
        let mut has_server = server.is_some();
        let res = try_unmount_with(
            &self.mount_point,
            &mut self.mounted,
            &mut has_server,
            run_macos_unmount_sequence,
            || {
                if let Some(mut s) = server.take() {
                    s.shutdown();
                }
            },
            |path| {
                let _ = fs::remove_dir(path);
            },
        );
        self.server = server;
        res
    }
}

impl Drop for MacLoopbackNfsMount {
    fn drop(&mut self) {
        if self.mounted {
            let _ = self.unmount();
        }
        if let Some(mut server) = self.server.take() {
            server.shutdown();
        }
    }
}

const UNMOUNT_CMD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const UNMOUNT_CMD_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(20);

fn read_pipe_bounded(
    pipe: impl std::io::Read + Send + 'static,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        use std::io::Read;
        let mut out = Vec::new();
        let _ = pipe.take(64 * 1024).read_to_end(&mut out);
        out
    })
}

fn run_command_captured(program: &str, args: &[&std::ffi::OsStr]) -> Result<(), String> {
    use std::process::Stdio;
    use std::time::Instant;

    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program} spawn failed: {e}"))?;

    let stdout_handle = child.stdout.take().map(read_pipe_bounded);
    let stderr_handle = child.stderr.take().map(read_pipe_bounded);

    let deadline = Instant::now() + UNMOUNT_CMD_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{program} timed out after {}s",
                        UNMOUNT_CMD_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep((deadline - now).min(UNMOUNT_CMD_POLL_INTERVAL));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program} wait failed: {e}"));
            }
        }
    };

    let stdout = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    if status.success() {
        return Ok(());
    }
    let stderr_str = String::from_utf8_lossy(&stderr).trim().to_string();
    let stdout_str = String::from_utf8_lossy(&stdout).trim().to_string();
    let detail = if !stderr_str.is_empty() {
        stderr_str
    } else {
        stdout_str
    };
    if detail.is_empty() {
        Err(format!("{program} exited with {status}"))
    } else {
        Err(format!("{program}: {detail}"))
    }
}

fn run_macos_unmount_sequence(mount_point: &Path) -> Result<(), String> {
    let mp = mount_point.as_os_str();
    let err1 = match run_command_captured("/sbin/umount", &[mp]) {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    let err2 = match run_command_captured("/sbin/umount", &[std::ffi::OsStr::new("-f"), mp]) {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    let err3 = match run_command_captured(
        "/usr/sbin/diskutil",
        &[
            std::ffi::OsStr::new("unmount"),
            std::ffi::OsStr::new("force"),
            mp,
        ],
    ) {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    Err(format!(
        "failed to unmount loopback NFSv3 volume at {} ({err1}; {err2}; {err3})",
        mount_point.display()
    ))
}

fn try_unmount_with(
    mount_point: &Path,
    mounted: &mut bool,
    has_server: &mut bool,
    mut run_unmount: impl FnMut(&Path) -> Result<(), String>,
    mut shutdown_server: impl FnMut(),
    mut remove_mount_dir: impl FnMut(&Path),
) -> Result<(), String> {
    if !*mounted {
        if *has_server {
            shutdown_server();
            *has_server = false;
        }
        return Ok(());
    }
    // Preserve `mounted == true`, server, and mount directory if unmount fails so callers can retry.
    run_unmount(mount_point)?;
    *mounted = false;
    if *has_server {
        shutdown_server();
        *has_server = false;
    }
    remove_mount_dir(mount_point);
    Ok(())
}

/// Inspect `NSPasteboardNameDrag` (`alwaysAllow`, zero TCC prompt) and return any local file URLs
/// currently on the system drag pasteboard.
#[must_use]
pub fn read_drag_pasteboard_file_urls() -> Vec<PathBuf> {
    autoreleasepool(|_| {
        let Ok(pb_cls) = class(c"NSPasteboard") else {
            return Vec::new();
        };
        // SAFETY: `NSPasteboardNameDrag` is an AppKit-exported `NSString *const` global symbol.
        let drag_name: *const AnyObject = unsafe { NSPasteboardNameDrag };
        if drag_name.is_null() {
            return Vec::new();
        }
        // SAFETY: `+[NSPasteboard pasteboardWithName:]` takes a non-nil `NSString *` and returns
        // an autoreleased `NSPasteboard *` that `msg_send!` retains.
        let pb: Option<Retained<AnyObject>> =
            unsafe { msg_send![pb_cls, pasteboardWithName: drag_name] };
        let Some(pb) = pb else {
            return Vec::new();
        };
        read_file_urls_from_pasteboard(&pb)
    })
}

/// Inspect `NSPasteboard.generalPasteboard` and return any local `public.file-url` entries.
///
/// Mirrors [`read_drag_pasteboard_file_urls`] for remote-to-local file copy/paste symmetry.
pub fn read_general_pasteboard_file_urls() -> Result<Vec<PathBuf>, String> {
    autoreleasepool(|_| {
        let pb_cls = class(c"NSPasteboard")?;
        // SAFETY: `+[NSPasteboard generalPasteboard]` takes no arguments and returns an
        // autoreleased `NSPasteboard *` that `msg_send!` retains.
        let pb: Option<Retained<AnyObject>> = unsafe { msg_send![pb_cls, generalPasteboard] };
        let pb = pb.ok_or_else(|| "NSPasteboard generalPasteboard returned nil".to_string())?;
        Ok(read_file_urls_from_pasteboard(&pb))
    })
}

/// Metadata describing a single lazy file promise ready for `NSFilePromiseProvider` /
/// `NSDraggingSession`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilePromiseDescriptor {
    /// Validated single-component file basename (no path separators or NUL bytes).
    pub file_name: String,
    /// Uniform Type Identifier (UTI) inferred for the promised item.
    pub uti: String,
    /// Backing lazy path (typically inside [`MacLoopbackNfsMount`]).
    pub lazy_path: PathBuf,
}

/// Infer a Uniform Type Identifier (UTI) for `path` from directory metadata or file extension.
#[must_use]
pub fn infer_uti_for_path(path: &Path) -> &'static str {
    if path.is_dir() {
        return "public.folder";
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return "public.data";
    };
    if ext.eq_ignore_ascii_case("pdf") {
        "com.adobe.pdf"
    } else if ext.eq_ignore_ascii_case("png") {
        "public.png"
    } else if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") {
        "public.jpeg"
    } else if ext.eq_ignore_ascii_case("txt") {
        "public.plain-text"
    } else if ext.eq_ignore_ascii_case("json") {
        "public.json"
    } else if ext.eq_ignore_ascii_case("zip") {
        "public.zip-archive"
    } else {
        "public.data"
    }
}

/// Validate `paths` and build [`FilePromiseDescriptor`] entries ready for `NSFilePromiseProvider`
/// / `NSDraggingSession`.
pub fn build_file_promise_descriptors(
    paths: &[PathBuf],
) -> Result<Vec<FilePromiseDescriptor>, String> {
    use std::os::unix::ffi::OsStrExt;

    if paths.is_empty() {
        return Err("no paths provided for file promise descriptors".to_string());
    }
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        if path.as_os_str().as_bytes().contains(&0) {
            return Err(format!(
                "file promise path must not contain NUL byte: {}",
                path.display()
            ));
        }
        let raw_name = path.file_name().ok_or_else(|| {
            format!(
                "file promise path must have a valid basename: {}",
                path.display()
            )
        })?;
        let file_name = raw_name
            .to_str()
            .ok_or_else(|| {
                format!(
                    "file promise basename is not valid UTF-8: {}",
                    path.display()
                )
            })?
            .to_string();
        if file_name.is_empty()
            || file_name == "."
            || file_name == ".."
            || file_name.contains(['/', '\\', '\0'])
        {
            return Err(format!("unsafe file promise basename: {file_name:?}"));
        }
        let uti = infer_uti_for_path(path).to_string();
        out.push(FilePromiseDescriptor {
            file_name,
            uti,
            lazy_path: path.clone(),
        });
    }
    Ok(out)
}

/// Publish local file URLs (typically pointing into [`MacLoopbackNfsMount`]) onto
/// `NSPasteboard.generalPasteboard` so `Cmd+V` into Finder/Chrome/Slack/editors stays lazy.
pub fn publish_lazy_file_urls_to_clipboard(paths: &[PathBuf]) -> Result<(), String> {
    if paths.is_empty() {
        return Err("no file URLs provided for clipboard publish".to_string());
    }
    autoreleasepool(|_| {
        let pb_cls = class(c"NSPasteboard")?;
        // SAFETY: `+[NSPasteboard generalPasteboard]` takes no arguments and returns an
        // autoreleased `NSPasteboard *` that `msg_send!` retains.
        let pb: Option<Retained<AnyObject>> = unsafe { msg_send![pb_cls, generalPasteboard] };
        let pb = pb.ok_or_else(|| "NSPasteboard generalPasteboard returned nil".to_string())?;
        write_file_urls_to_pasteboard(&pb, paths)
    })
}

fn read_file_urls_from_pasteboard(pb: &AnyObject) -> Vec<PathBuf> {
    let (Ok(url_cls), Ok(array_cls)) = (class(c"NSURL"), class(c"NSArray")) else {
        return Vec::new();
    };
    let cls_obj: *const AnyObject = std::ptr::from_ref(url_cls).cast();
    // SAFETY: `+[NSArray arrayWithObject:]` takes a live `'static` registered class object and
    // returns an autoreleased `NSArray *` that `msg_send!` retains.
    let classes: Option<Retained<AnyObject>> =
        unsafe { msg_send![array_cls, arrayWithObject: cls_obj] };
    let Some(classes) = classes else {
        return Vec::new();
    };
    let no_options: Option<&AnyObject> = None;
    // SAFETY: `-[NSPasteboard readObjectsForClasses:options:]` takes a live `NSArray<Class> *`
    // and nullable `NSDictionary *`, returning an autoreleased `NSArray<NSURL *> *` (or nil).
    let urls: Option<Retained<AnyObject>> =
        unsafe { msg_send![pb, readObjectsForClasses: &*classes, options: no_options] };
    let Some(urls) = urls else {
        return Vec::new();
    };
    // SAFETY: `-[NSArray count]` takes no arguments and returns `NSUInteger`.
    let count: usize = unsafe { msg_send![&*urls, count] };
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        // SAFETY: `i < count`, so `-[NSArray objectAtIndex:]` returns a valid `NSURL *`.
        let url: Option<Retained<AnyObject>> = unsafe { msg_send![&*urls, objectAtIndex: i] };
        let Some(url) = url else {
            continue;
        };
        // SAFETY: `-[NSURL isFileURL]` takes no arguments and returns `BOOL`.
        let is_file: bool = unsafe { msg_send![&*url, isFileURL] };
        if !is_file {
            continue;
        }
        // SAFETY: `-[NSURL path]` takes no arguments and returns an `NSString *` (or nil).
        let path: Option<Retained<AnyObject>> = unsafe { msg_send![&*url, path] };
        if let Some(p) = path.as_deref().and_then(ns_string_to_string) {
            out.push(PathBuf::from(p));
        }
    }
    out
}

fn write_file_urls_to_pasteboard(pb: &AnyObject, paths: &[PathBuf]) -> Result<(), String> {
    let items_cls = class(c"NSMutableArray")?;
    // SAFETY: `+[NSMutableArray new]` returns an owned empty `NSMutableArray *`.
    let items: Option<Retained<AnyObject>> = unsafe { msg_send![items_cls, new] };
    let items = items.ok_or_else(|| "[NSMutableArray new] returned nil".to_string())?;
    let ns_type = ns_string(UTI_FILE_URL)?;

    for path in paths {
        if !path.is_absolute() {
            return Err(format!(
                "clipboard file URL must be absolute: {}",
                path.display()
            ));
        }
        let url_str = file_url_string(path)?;
        let item_cls = class(c"NSPasteboardItem")?;
        // SAFETY: `+[NSPasteboardItem new]` returns an owned `NSPasteboardItem *`.
        let item: Option<Retained<AnyObject>> = unsafe { msg_send![item_cls, new] };
        let item = item.ok_or_else(|| "[NSPasteboardItem new] returned nil".to_string())?;
        // SAFETY: `-[NSPasteboardItem setString:forType:]` takes two live `NSString *` arguments.
        let ok: bool = unsafe { msg_send![&*item, setString: &*url_str, forType: &*ns_type] };
        if !ok {
            return Err(format!(
                "NSPasteboardItem setString:forType: failed for {}",
                path.display()
            ));
        }
        // SAFETY: `-[NSMutableArray addObject:]` retains `item` inside `items`.
        let _: () = unsafe { msg_send![&*items, addObject: &*item] };
    }

    // SAFETY: `-[NSPasteboard clearContents]` takes no arguments and returns `NSInteger`.
    let _: isize = unsafe { msg_send![pb, clearContents] };
    // SAFETY: `-[NSPasteboard writeObjects:]` takes a live `NSArray *` of `NSPasteboardItem`.
    let ok: bool = unsafe { msg_send![pb, writeObjects: &*items] };
    if !ok {
        return Err("NSPasteboard writeObjects: failed".to_string());
    }
    Ok(())
}

fn is_active_nfs_mount(mount_point: &Path) -> bool {
    let Ok(output) = Command::new("/sbin/mount").output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut candidates = vec![normalize_mount_path(mount_point)];
    // Canonicalise only the parent directory (never follow a leaf symlink).
    if let (Some(parent), Some(name)) = (mount_point.parent(), mount_point.file_name())
        && !parent.as_os_str().is_empty()
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        let joined = normalize_mount_path(&canon_parent.join(name));
        if !candidates.contains(&joined) {
            candidates.push(joined);
        }
    }
    let refs: Vec<&Path> = candidates.iter().map(PathBuf::as_path).collect();
    parse_active_nfs_mount_match(&text, &refs)
}

fn normalize_mount_path(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    let trimmed = s.trim_end_matches('/');
    if trimmed.is_empty() {
        PathBuf::from("/")
    } else {
        PathBuf::from(trimmed)
    }
}

fn parse_active_nfs_mount_match(mount_output: &str, candidates: &[&Path]) -> bool {
    for line in mount_output.lines() {
        let Some((_, rest)) = line.split_once(" on ") else {
            continue;
        };
        let Some((mounted_str, flags_part)) = rest.rsplit_once(" (") else {
            continue;
        };
        let is_nfs = flags_part.starts_with("nfs,") || flags_part.starts_with("nfs)");
        if !is_nfs {
            continue;
        }
        let mounted = normalize_mount_path(Path::new(mounted_str));
        if candidates.contains(&mounted.as_path()) {
            return true;
        }
    }
    false
}

fn class(name: &CStr) -> Result<&'static AnyClass, String> {
    AnyClass::get(name).ok_or_else(|| format!("Objective-C class {name:?} not found"))
}

fn ns_string(s: &str) -> Result<Retained<AnyObject>, String> {
    let cls = class(c"NSString")?;
    // SAFETY: `+[NSString alloc]` returns an uninitialized instance.
    let alloc: Allocated<AnyObject> = unsafe { msg_send![cls, alloc] };
    // SAFETY: `-[NSString initWithBytes:length:encoding:]` reads `s.len()` valid UTF-8 bytes
    // borrowed for the call and consumes the `alloc`ed receiver.
    let out: Option<Retained<AnyObject>> = unsafe {
        msg_send![
            alloc,
            initWithBytes: s.as_ptr().cast::<c_void>(),
            length: s.len(),
            encoding: NS_UTF8_STRING_ENCODING
        ]
    };
    out.ok_or_else(|| "NSString initWithBytes failed".to_string())
}

fn ns_string_to_string(s: &AnyObject) -> Option<String> {
    // SAFETY: `-[NSString dataUsingEncoding:]` returns an autoreleased `NSData *` (or nil).
    let data: Option<Retained<AnyObject>> =
        unsafe { msg_send![s, dataUsingEncoding: NS_UTF8_STRING_ENCODING] };
    let data = data?;
    // SAFETY: `-[NSData length]` takes no arguments and returns `NSUInteger`.
    let len: usize = unsafe { msg_send![&*data, length] };
    if len == 0 {
        return Some(String::new());
    }
    // SAFETY: `-[NSData bytes]` returns a read-only pointer to `len` immutable bytes.
    let ptr: *const c_void = unsafe { msg_send![&*data, bytes] };
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` points to `len` initialised bytes owned by borrowed `data`.
    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
    String::from_utf8(bytes.to_vec()).ok()
}

fn file_url_string(path: &Path) -> Result<Retained<AnyObject>, String> {
    let path_str = path
        .to_str()
        .ok_or_else(|| format!("path is not valid UTF-8: {}", path.display()))?;
    let ns_path = ns_string(path_str)?;
    let cls = class(c"NSURL")?;
    // SAFETY: `+[NSURL fileURLWithPath:]` takes a live `NSString *` and returns an autoreleased
    // `NSURL *` that `msg_send!` retains.
    let url: Option<Retained<AnyObject>> = unsafe { msg_send![cls, fileURLWithPath: &*ns_path] };
    let url = url.ok_or_else(|| "NSURL fileURLWithPath: failed".to_string())?;
    // SAFETY: `-[NSURL absoluteString]` takes no arguments and returns an `NSString *`.
    let abs: Option<Retained<AnyObject>> = unsafe { msg_send![&*url, absoluteString] };
    abs.ok_or_else(|| "NSURL absoluteString failed".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::{Read, Seek, SeekFrom};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::lazy_fs::{LAZY_FS_ROOT_HANDLE, LazyFsEntry, LazyFsError};
    use crate::nfs_loopback::SPOTLIGHT_BLOCKER_NAME;

    const ONE_GIB: u64 = 1024 * 1024 * 1024;
    const HALF_GIB: u64 = 512 * 1024 * 1024;
    const FILE_HANDLE: u64 = 2;

    fn pattern_byte(offset: u64) -> u8 {
        ((offset.wrapping_mul(31) ^ (offset >> 11) ^ 0xA5) & 0xFF) as u8
    }

    struct Virtual1GibFs {
        file_read_calls: Arc<AtomicUsize>,
        file_bytes_read: Arc<AtomicU64>,
    }

    impl LazyRemoteFs for Virtual1GibFs {
        fn stat(&self, handle: u64) -> Result<LazyFsEntry, LazyFsError> {
            match handle {
                LAZY_FS_ROOT_HANDLE => Ok(LazyFsEntry {
                    handle: LAZY_FS_ROOT_HANDLE,
                    parent_handle: LAZY_FS_ROOT_HANDLE,
                    name: String::new(),
                    size_bytes: 0,
                    is_dir: true,
                    mtime_unix_s: 1_700_000_000,
                }),
                FILE_HANDLE => Ok(LazyFsEntry {
                    handle: FILE_HANDLE,
                    parent_handle: LAZY_FS_ROOT_HANDLE,
                    name: "lazy-1gib.bin".to_string(),
                    size_bytes: ONE_GIB,
                    is_dir: false,
                    mtime_unix_s: 1_700_000_123,
                }),
                _ => Err(LazyFsError::NotFound),
            }
        }

        fn lookup(&self, parent_handle: u64, name: &str) -> Result<LazyFsEntry, LazyFsError> {
            if parent_handle == LAZY_FS_ROOT_HANDLE && name == "lazy-1gib.bin" {
                return self.stat(FILE_HANDLE);
            }
            Err(LazyFsError::NotFound)
        }

        fn readdir(&self, dir_handle: u64) -> Result<Vec<LazyFsEntry>, LazyFsError> {
            if dir_handle != LAZY_FS_ROOT_HANDLE {
                return Err(LazyFsError::NotADirectory);
            }
            Ok(vec![self.stat(FILE_HANDLE)?])
        }

        fn read_range(&self, handle: u64, offset: u64, len: u32) -> Result<Vec<u8>, LazyFsError> {
            if handle != FILE_HANDLE {
                return Err(LazyFsError::NotFound);
            }
            self.file_read_calls.fetch_add(1, Ordering::AcqRel);
            if offset >= ONE_GIB {
                return Ok(Vec::new());
            }
            let avail = (ONE_GIB - offset).min(u64::from(len)) as usize;
            let data: Vec<u8> = (0..avail)
                .map(|i| pattern_byte(offset + i as u64))
                .collect();
            self.file_bytes_read
                .fetch_add(data.len() as u64, Ordering::AcqRel);
            Ok(data)
        }
    }

    #[test]
    fn parse_mount_output_matches_exact_nfs_paths_only() {
        let sample = "\
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
127.0.0.1:/ on /private/tmp/pi-mnt (nfs, nodev, nosuid, read-only, nobrowse, mounted by micheal)
127.0.0.1:/ on /private/tmp/pi-mnt-other (nfs, nodev, nosuid, read-only, nobrowse)
/dev/disk4 on /private/tmp/apfs-mnt (apfs, local)
";
        assert!(parse_active_nfs_mount_match(
            sample,
            &[Path::new("/tmp/pi-mnt"), Path::new("/private/tmp/pi-mnt")]
        ));
        assert!(!parse_active_nfs_mount_match(
            sample,
            &[Path::new("/private/tmp/pi-m")]
        ));
        assert!(!parse_active_nfs_mount_match(
            sample,
            &[Path::new("/private/tmp/apfs-mnt")]
        ));
    }

    #[test]
    fn unique_pasteboard_lazy_file_urls_round_trip() {
        autoreleasepool(|_| {
            let pb_cls = class(c"NSPasteboard").unwrap();
            // SAFETY: `+[NSPasteboard pasteboardWithUniqueName]` creates a private pasteboard.
            let pb: Retained<AnyObject> = unsafe { msg_send![pb_cls, pasteboardWithUniqueName] };
            let paths = vec![
                PathBuf::from("/tmp/plugged-in-test-a.bin"),
                PathBuf::from("/tmp/plugged-in-test-b.txt"),
            ];
            write_file_urls_to_pasteboard(&pb, &paths).unwrap();
            let got = read_file_urls_from_pasteboard(&pb);
            // SAFETY: releases the private unique pasteboard's server resources.
            let _: () = unsafe { msg_send![&*pb, releaseGlobally] };
            assert_eq!(got, paths);
        });
    }

    #[test]
    fn live_macos_loopback_nfs_mount_serves_lazy_1gib_file_and_unmounts_cleanly() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mount_dir = std::env::temp_dir().join(format!(
            "plugged-in-nfs-live-{}-{nanos}",
            std::process::id()
        ));

        let read_calls = Arc::new(AtomicUsize::new(0));
        let bytes_read = Arc::new(AtomicU64::new(0));
        let backend = Arc::new(Virtual1GibFs {
            file_read_calls: Arc::clone(&read_calls),
            file_bytes_read: Arc::clone(&bytes_read),
        });

        let mut mount = MacLoopbackNfsMount::mount(mount_dir.clone(), backend)
            .expect("mount loopback NFSv3 on live macOS");
        assert!(is_active_nfs_mount(&mount_dir));

        let names: Vec<String> = fs::read_dir(mount.mount_point())
            .expect("read_dir mount")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.contains(&"lazy-1gib.bin".to_string()));
        assert!(!names.contains(&SPOTLIGHT_BLOCKER_NAME.to_string()));

        let file_path = mount.mount_point().join("lazy-1gib.bin");
        assert_eq!(fs::metadata(&file_path).unwrap().len(), ONE_GIB);
        assert_eq!(
            fs::metadata(mount.mount_point().join(SPOTLIGHT_BLOCKER_NAME))
                .unwrap()
                .len(),
            0
        );

        // Listing and stating must not trigger file payload reads.
        assert_eq!(read_calls.load(Ordering::Acquire), 0);
        assert_eq!(bytes_read.load(Ordering::Acquire), 0);

        // Read 64 bytes at offset 0 and at 512 MiB.
        let mut f = fs::File::open(&file_path).expect("open lazy-1gib.bin");
        let mut buf = [0u8; 64];
        for offset in [0_u64, HALF_GIB] {
            f.seek(SeekFrom::Start(offset)).unwrap();
            f.read_exact(&mut buf).unwrap();
            let expected: Vec<u8> = (0..64).map(|i| pattern_byte(offset + i)).collect();
            assert_eq!(buf.as_slice(), expected.as_slice());
        }
        assert!(read_calls.load(Ordering::Acquire) > 0);
        assert!(bytes_read.load(Ordering::Acquire) < 1024 * 1024);

        // Read-only mount rejects writes.
        assert!(OpenOptions::new().write(true).open(&file_path).is_err());

        mount.unmount().expect("unmount cleanly");
        assert!(!is_active_nfs_mount(&mount_dir));
        let _ = fs::remove_dir(&mount_dir);
    }

    #[test]
    fn unmount_preserves_retryable_state_until_unmount_succeeds() {
        let mount_point = PathBuf::from("/tmp/plugged-in-retry-test");
        let mut mounted = true;
        let mut has_server = true;
        let mut shutdown_calls = 0usize;
        let mut removed_dirs = 0usize;

        // First attempt fails -> state preserved (mounted, server alive, dir untouched).
        let err = try_unmount_with(
            &mount_point,
            &mut mounted,
            &mut has_server,
            |_| Err("busy".to_string()),
            || shutdown_calls += 1,
            |_| removed_dirs += 1,
        )
        .unwrap_err();
        assert!(err.contains("busy"));
        assert!(mounted);
        assert!(has_server);
        assert_eq!(shutdown_calls, 0);
        assert_eq!(removed_dirs, 0);

        // Retry succeeds -> clears mounted, shuts down server, removes mount dir.
        try_unmount_with(
            &mount_point,
            &mut mounted,
            &mut has_server,
            |_| Ok(()),
            || shutdown_calls += 1,
            |p| {
                assert_eq!(p, mount_point.as_path());
                removed_dirs += 1;
            },
        )
        .expect("retry unmount succeeds");
        assert!(!mounted);
        assert!(!has_server);
        assert_eq!(shutdown_calls, 1);
        assert_eq!(removed_dirs, 1);

        // Third call is idempotent.
        try_unmount_with(
            &mount_point,
            &mut mounted,
            &mut has_server,
            |_| panic!("unmount must not run twice"),
            || shutdown_calls += 1,
            |_| removed_dirs += 1,
        )
        .expect("idempotent unmount");
        assert_eq!(shutdown_calls, 1);
        assert_eq!(removed_dirs, 1);
    }

    #[test]
    fn infer_uti_for_path_maps_extensions_and_directories() {
        assert_eq!(
            infer_uti_for_path(Path::new("/tmp/doc.pdf")),
            "com.adobe.pdf"
        );
        assert_eq!(
            infer_uti_for_path(Path::new("/tmp/DOC.PDF")),
            "com.adobe.pdf"
        );
        assert_eq!(infer_uti_for_path(Path::new("/tmp/img.png")), "public.png");
        assert_eq!(infer_uti_for_path(Path::new("/tmp/a.jpg")), "public.jpeg");
        assert_eq!(infer_uti_for_path(Path::new("/tmp/a.JPEG")), "public.jpeg");
        assert_eq!(
            infer_uti_for_path(Path::new("/tmp/readme.txt")),
            "public.plain-text"
        );
        assert_eq!(
            infer_uti_for_path(Path::new("/tmp/cfg.json")),
            "public.json"
        );
        assert_eq!(
            infer_uti_for_path(Path::new("/tmp/arc.zip")),
            "public.zip-archive"
        );
        assert_eq!(
            infer_uti_for_path(Path::new("/tmp/blob.bin")),
            "public.data"
        );
        assert_eq!(infer_uti_for_path(Path::new("/tmp/noext")), "public.data");

        let dir = std::env::temp_dir().join(format!("plugged-in-uti-dir-{}", std::process::id()));
        let _ = fs::remove_dir(&dir);
        fs::create_dir(&dir).expect("create temp dir");
        assert_eq!(infer_uti_for_path(&dir), "public.folder");
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn build_file_promise_descriptors_validates_names_and_rejects_bad_paths() {
        assert!(build_file_promise_descriptors(&[]).is_err());
        assert!(build_file_promise_descriptors(&[PathBuf::from("/")]).is_err());
        assert!(build_file_promise_descriptors(&[PathBuf::from("/tmp/..")]).is_err());
        assert!(build_file_promise_descriptors(&[PathBuf::from("bad\\name.txt")]).is_err());

        let paths = vec![
            PathBuf::from("/tmp/report.pdf"),
            PathBuf::from("/tmp/data.json"),
        ];
        let descriptors = build_file_promise_descriptors(&paths).expect("valid descriptors");
        assert_eq!(
            descriptors,
            vec![
                FilePromiseDescriptor {
                    file_name: "report.pdf".to_string(),
                    uti: "com.adobe.pdf".to_string(),
                    lazy_path: PathBuf::from("/tmp/report.pdf"),
                },
                FilePromiseDescriptor {
                    file_name: "data.json".to_string(),
                    uti: "public.json".to_string(),
                    lazy_path: PathBuf::from("/tmp/data.json"),
                },
            ]
        );
    }
}
