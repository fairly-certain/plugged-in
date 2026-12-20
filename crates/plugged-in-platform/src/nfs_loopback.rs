#![forbid(unsafe_code)]
//! Pure safe Rust clean-room RFC 1057 (SunRPC v2 TCP record marking) and RFC 1813
//! (Mount v3 + NFSv3) read-only loopback server backed by [`LazyRemoteFs`].
//!
//! Designed for unprivileged macOS `mount_nfs` mounts (verified live on macOS 27.3) and
//! deterministic cross-platform TCP RPC tests:
//! - Strictly binds `127.0.0.1:0` (never `0.0.0.0`).
//! - Caps incoming RPC record size (`MAX_RPC_MESSAGE_BYTES`) and concurrent TCP connections
//!   (`MAX_CONCURRENT_CONNS`).
//! - Synthesises a hidden empty 0-byte `.metadata_never_index` file in the root directory so
//!   macOS Spotlight / ImageCapture stop crawling virtual remote files.
//! - Returns `NFS3ERR_ROFS` for every mutating NFSv3 procedure.

use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::lazy_fs::{LAZY_FS_ROOT_HANDLE, LazyFsEntry, LazyFsError, LazyRemoteFs};

// SunRPC v2 constants (RFC 1057).
const RPC_CALL: u32 = 0;
const RPC_REPLY: u32 = 1;
const MSG_ACCEPTED: u32 = 0;
const MSG_DENIED: u32 = 1;
const RPC_MISMATCH: u32 = 0;
const RPC_VERS: u32 = 2;
const AUTH_NULL: u32 = 0;

const ACCEPT_SUCCESS: u32 = 0;
const ACCEPT_PROG_UNAVAIL: u32 = 1;
const ACCEPT_PROG_MISMATCH: u32 = 2;
const ACCEPT_PROC_UNAVAIL: u32 = 3;
const ACCEPT_GARBAGE_ARGS: u32 = 4;

const RECORD_LAST_FRAG_BIT: u32 = 0x8000_0000;
const RECORD_FRAG_LEN_MASK: u32 = 0x7FFF_FFFF;

// ONC RPC program / version numbers.
const MOUNT_PROG: u32 = 100_005;
const MOUNT_VERS: u32 = 3;
const NFS_PROG: u32 = 100_003;
const NFS_VERS: u32 = 3;

// Mount v3 procedures (RFC 1813 Appendix I).
const MOUNTPROC3_NULL: u32 = 0;
const MOUNTPROC3_MNT: u32 = 1;
const MOUNTPROC3_UMNT: u32 = 3;
const MOUNTPROC3_UMNTALL: u32 = 4;
const MOUNTPROC3_EXPORT: u32 = 5;

const MNT3_OK: u32 = 0;
const MNT3ERR_NOENT: u32 = 2;

// NFSv3 procedures (RFC 1813 Section 3).
const NFSPROC3_NULL: u32 = 0;
const NFSPROC3_GETATTR: u32 = 1;
const NFSPROC3_SETATTR: u32 = 2;
const NFSPROC3_LOOKUP: u32 = 3;
const NFSPROC3_ACCESS: u32 = 4;
const NFSPROC3_READLINK: u32 = 5;
const NFSPROC3_READ: u32 = 6;
const NFSPROC3_WRITE: u32 = 7;
const NFSPROC3_CREATE: u32 = 8;
const NFSPROC3_MKDIR: u32 = 9;
const NFSPROC3_SYMLINK: u32 = 10;
const NFSPROC3_MKNOD: u32 = 11;
const NFSPROC3_REMOVE: u32 = 12;
const NFSPROC3_RMDIR: u32 = 13;
const NFSPROC3_RENAME: u32 = 14;
const NFSPROC3_LINK: u32 = 15;
const NFSPROC3_READDIR: u32 = 16;
const NFSPROC3_READDIRPLUS: u32 = 17;
const NFSPROC3_FSSTAT: u32 = 18;
const NFSPROC3_FSINFO: u32 = 19;
const NFSPROC3_PATHCONF: u32 = 20;
const NFSPROC3_COMMIT: u32 = 21;

// NFSv3 status codes (RFC 1813 Section 2.6).
const NFS3_OK: u32 = 0;
const NFS3ERR_NOENT: u32 = 2;
const NFS3ERR_IO: u32 = 5;
const NFS3ERR_ACCES: u32 = 13;
const NFS3ERR_NOTDIR: u32 = 20;
const NFS3ERR_ISDIR: u32 = 21;
const NFS3ERR_INVAL: u32 = 22;
const NFS3ERR_ROFS: u32 = 30;
const NFS3ERR_STALE: u32 = 70;
const NFS3ERR_BADHANDLE: u32 = 10_001;
const NFS3ERR_NOTSUPP: u32 = 10_004;
const NFS3ERR_TOOSMALL: u32 = 10_005;

// NFSv3 file types.
const NF3REG: u32 = 1;
const NF3DIR: u32 = 2;

// NFSv3 ACCESS bits (RFC 1813 Section 3.3.4).
const ACCESS3_READ: u32 = 0x0001;
const ACCESS3_LOOKUP: u32 = 0x0002;

// Fixed XDR overhead for READDIR3resok / READDIRPLUS3resok (excluding SunRPC reply header):
// status(4) + dir_attributes(post_op_attr: 4 + 84) + cookieverf(8) + end(4) + eof(4) = 108.
const READDIR_FIXED_OVERHEAD: usize = 108;

// NFSv3 FSINFO properties (RFC 1813 Section 3.3.19).
const FSF3_HOMOGENEOUS: u32 = 0x0008;

// Stable virtual filesystem identifier ("PIFS\0\0\0\x01").
const VIRTUAL_FSID: u64 = 0x5049_4653_0000_0001;
const MAX_VIRTUAL_FILESIZE: u64 = 1_u64 << 50;
const VIRTUAL_TOTAL_BYTES: u64 = 1_u64 << 40;
const VIRTUAL_TOTAL_FILES: u64 = 1_000_000;
const COOKIEVERF_ZERO: [u8; 8] = [0; 8];
const CONN_READ_TIMEOUT: Duration = Duration::from_millis(200);
const CONN_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum `READ` / `READDIR` payload size advertised and enforced (`128 KiB`).
pub const NFS_LOOPBACK_RTMAX: u32 = 128 * 1024;
/// Preferred `READ` / `READDIR` transfer size advertised in `FSINFO` (`64 KiB`).
pub const NFS_LOOPBACK_RTPREF: u32 = 64 * 1024;
/// Virtual empty file synthesised in the root directory to stop macOS Spotlight indexing.
pub const SPOTLIGHT_BLOCKER_NAME: &str = ".metadata_never_index";
/// Reserved file handle for [`SPOTLIGHT_BLOCKER_NAME`].
pub const SPOTLIGHT_BLOCKER_HANDLE: u64 = u64::MAX - 1;
/// Upper bound on an incoming reassembled SunRPC TCP message (`1 MiB`).
pub const MAX_RPC_MESSAGE_BYTES: usize = 1024 * 1024;
/// Maximum simultaneous TCP connections served by [`LoopbackNfsServer`].
pub const MAX_CONCURRENT_CONNS: usize = 16;
/// Maximum in-flight NFSv3 RPCs dispatched concurrently across the server worker pool.
const MAX_INFLIGHT_RPCS: usize = 16;
/// Upper bound on cached immutable `handle -> LazyFsEntry` entries per loopback mount.
const ATTR_CACHE_MAX_ENTRIES: usize = 4096;
/// Upper bound on how long a cached entry may be reused by `READ` without revalidating.
const ATTR_CACHE_TTL: Duration = Duration::from_secs(5);

struct CachedEntry {
    entry: LazyFsEntry,
    cached_at: Instant,
}

struct RpcJob {
    msg: Vec<u8>,
    writer: Arc<Mutex<TcpStream>>,
    stop: Arc<AtomicBool>,
}

struct RpcQueueState {
    jobs: VecDeque<RpcJob>,
    closing: bool,
}

struct RpcWorkerPool {
    state: Mutex<RpcQueueState>,
    not_empty: Condvar,
    not_full: Condvar,
    workers: Mutex<Vec<JoinHandle<()>>>,
    active_workers: Arc<(Mutex<usize>, Condvar)>,
}

impl RpcWorkerPool {
    fn start(ctx: &ServerContext) -> std::io::Result<Arc<Self>> {
        let pool = Arc::new(Self {
            state: Mutex::new(RpcQueueState {
                jobs: VecDeque::with_capacity(MAX_INFLIGHT_RPCS),
                closing: false,
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
            workers: Mutex::new(Vec::with_capacity(MAX_INFLIGHT_RPCS)),
            active_workers: Arc::new((Mutex::new(0usize), Condvar::new())),
        });
        struct WorkerExitGuard {
            active: Arc<(Mutex<usize>, Condvar)>,
        }
        impl Drop for WorkerExitGuard {
            fn drop(&mut self) {
                let (lock, cv) = &*self.active;
                if let Ok(mut count) = lock.lock() {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        cv.notify_all();
                    }
                }
            }
        }
        let mut spawn_err: Option<std::io::Error> = None;
        {
            let mut workers = pool
                .workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for _ in 0..MAX_INFLIGHT_RPCS {
                let p = Arc::clone(&pool);
                let worker_ctx = ctx.clone();
                let active = Arc::clone(&pool.active_workers);
                if let Ok(mut count) = pool.active_workers.0.lock() {
                    *count += 1;
                }
                match thread::Builder::new()
                    .name("plugged-in-nfs-rpc".into())
                    .spawn(move || {
                        let _exit_guard = WorkerExitGuard { active };
                        while let Some(job) = p.pop() {
                            if job.stop.load(Ordering::Acquire) {
                                continue;
                            }
                            let Some(reply) = dispatch_rpc_message(&job.msg, &worker_ctx) else {
                                let guard = job
                                    .writer
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let _ = guard.shutdown(Shutdown::Both);
                                continue;
                            };
                            if job.stop.load(Ordering::Acquire) {
                                continue;
                            }
                            let mut guard = job
                                .writer
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if write_rpc_record(&mut guard, &reply).is_err() {
                                let _ = guard.shutdown(Shutdown::Both);
                            }
                        }
                    }) {
                    Ok(handle) => workers.push(handle),
                    Err(err) => {
                        let (lock, cv) = &*pool.active_workers;
                        if let Ok(mut count) = lock.lock() {
                            *count = count.saturating_sub(1);
                            if *count == 0 {
                                cv.notify_all();
                            }
                        }
                        spawn_err = Some(err);
                        break;
                    }
                }
            }
        }
        if let Some(err) = spawn_err {
            pool.shutdown_with_deadline(Instant::now() + SHUTDOWN_JOIN_TIMEOUT);
            return Err(err);
        }
        Ok(pool)
    }

    fn push(&self, job: RpcJob) -> bool {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard.jobs.len() >= MAX_INFLIGHT_RPCS && !guard.closing {
            if job.stop.load(Ordering::Acquire) {
                return false;
            }
            let (g, _) = self
                .not_full
                .wait_timeout(guard, Duration::from_millis(50))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = g;
        }
        if guard.closing || job.stop.load(Ordering::Acquire) {
            return false;
        }
        guard.jobs.push_back(job);
        self.not_empty.notify_one();
        true
    }

    fn pop(&self) -> Option<RpcJob> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(job) = guard.jobs.pop_front() {
                self.not_full.notify_one();
                return Some(job);
            }
            if guard.closing {
                return None;
            }
            guard = self
                .not_empty
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    fn shutdown_with_deadline(&self, deadline: Instant) {
        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.closing {
                return;
            }
            guard.closing = true;
            self.not_empty.notify_all();
            self.not_full.notify_all();
        }
        let all_done = {
            let (lock, cv) = &*self.active_workers;
            if let Ok(mut count) = lock.lock() {
                loop {
                    if *count == 0 {
                        break true;
                    }
                    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                        break false;
                    };
                    match cv.wait_timeout(count, remaining) {
                        Ok((guard, _)) => count = guard,
                        Err(_) => break false,
                    }
                }
            } else {
                false
            }
        };
        let workers: Vec<JoinHandle<()>> = self
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain(..)
            .collect();
        for w in workers {
            if all_done || w.is_finished() {
                let _ = w.join();
            }
            // Otherwise detach cleanly so a stalled backend read cannot hang shutdown/Drop.
        }
    }
}

#[derive(Clone)]
struct ServerContext {
    backend: Arc<dyn LazyRemoteFs>,
    attr_cache: Arc<Mutex<HashMap<u64, CachedEntry>>>,
    uid: u32,
    gid: u32,
}

impl ServerContext {
    fn cache_entry(&self, entry: &LazyFsEntry) {
        if let Ok(mut cache) = self.attr_cache.lock()
            && (cache.contains_key(&entry.handle) || cache.len() < ATTR_CACHE_MAX_ENTRIES)
        {
            cache.insert(
                entry.handle,
                CachedEntry {
                    entry: entry.clone(),
                    cached_at: Instant::now(),
                },
            );
        }
    }

    fn evict_entry(&self, handle: u64) {
        if let Ok(mut cache) = self.attr_cache.lock() {
            cache.remove(&handle);
        }
    }

    fn cached_entry(&self, handle: u64) -> Option<LazyFsEntry> {
        let mut cache = self.attr_cache.lock().ok()?;
        let cached = cache.get(&handle)?;
        if cached.cached_at.elapsed() < ATTR_CACHE_TTL {
            Some(cached.entry.clone())
        } else {
            cache.remove(&handle);
            None
        }
    }
}

/// Running loopback-only read-only Mount v3 + NFSv3 TCP server.
///
/// Shuts down cleanly within a bounded deadline on [`Self::shutdown`] or [`Drop`]: signals stop,
/// shuts down all active client sockets, wakes the accept loop via a loopback connect, and waits
/// for the accept and connection threads up to a bounded deadline.
pub struct LoopbackNfsServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    active_streams: Arc<Mutex<Vec<(u64, TcpStream)>>>,
    rpc_pool: Arc<RpcWorkerPool>,
    accept_done: Arc<(Mutex<bool>, Condvar)>,
    accept_thread: Option<JoinHandle<()>>,
}

impl LoopbackNfsServer {
    /// Start listening on `127.0.0.1:0` with default `(uid=0, gid=0)` display ownership.
    ///
    /// Regular files are always served read-only (`0o444`) and directories `0o555`, so any local
    /// user can read them regardless of the reported `uid`/`gid`.
    pub fn start(backend: Arc<dyn LazyRemoteFs>) -> std::io::Result<Self> {
        Self::start_with_owner(backend, 0, 0)
    }

    /// Start listening on `127.0.0.1:0`, reporting `(uid, gid)` in NFSv3 `fattr3` replies.
    pub fn start_with_owner(
        backend: Arc<dyn LazyRemoteFs>,
        uid: u32,
        gid: u32,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let active_streams = Arc::new(Mutex::new(Vec::new()));
        let accept_done = Arc::new((Mutex::new(false), Condvar::new()));
        let ctx = ServerContext {
            backend,
            attr_cache: Arc::new(Mutex::new(HashMap::new())),
            uid,
            gid,
        };
        let rpc_pool = RpcWorkerPool::start(&ctx)?;
        let pool_accept = Arc::clone(&rpc_pool);
        let stop_accept = Arc::clone(&stop);
        let streams_accept = Arc::clone(&active_streams);
        let done_accept = Arc::clone(&accept_done);

        let accept_thread = match thread::Builder::new()
            .name("plugged-in-nfs-accept".into())
            .spawn(move || {
                accept_loop(listener, pool_accept, stop_accept, streams_accept);
                let (lock, cv) = &*done_accept;
                if let Ok(mut finished) = lock.lock() {
                    *finished = true;
                    cv.notify_all();
                }
            }) {
            Ok(handle) => handle,
            Err(err) => {
                rpc_pool.shutdown_with_deadline(Instant::now() + SHUTDOWN_JOIN_TIMEOUT);
                return Err(err);
            }
        };

        Ok(Self {
            addr,
            stop,
            active_streams,
            rpc_pool,
            accept_done,
            accept_thread: Some(accept_thread),
        })
    }

    /// Bound loopback port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Bound loopback socket address (always `127.0.0.1:<port>`).
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stop accepting new connections, shut down active sockets, and wait up to a bounded
    /// deadline for worker threads to exit.
    pub fn shutdown(&mut self) {
        if self.stop.swap(true, Ordering::AcqRel) {
            return;
        }
        shutdown_all_streams(&self.active_streams);
        // Wake `listener.accept()` immediately without polling.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
        // Single shared deadline across the accept thread and the entire RPC worker pool.
        let deadline = Instant::now() + SHUTDOWN_JOIN_TIMEOUT;
        if let Some(handle) = self.accept_thread.take() {
            let (lock, cv) = &*self.accept_done;
            let is_done = if let Ok(mut finished) = lock.lock() {
                loop {
                    if *finished {
                        break true;
                    }
                    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                        break false;
                    };
                    match cv.wait_timeout(finished, remaining) {
                        Ok((guard, _)) => finished = guard,
                        Err(_) => break false,
                    }
                }
            } else {
                false
            };
            if is_done {
                let _ = handle.join();
            }
        }
        self.rpc_pool.shutdown_with_deadline(deadline);
    }
}

impl Drop for LoopbackNfsServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn shutdown_all_streams(active_streams: &Mutex<Vec<(u64, TcpStream)>>) {
    if let Ok(guard) = active_streams.lock() {
        for (_, stream) in guard.iter() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

struct ConnGuard {
    id: u64,
    active_streams: Arc<Mutex<Vec<(u64, TcpStream)>>>,
    active_count: Arc<(Mutex<usize>, Condvar)>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Ok(mut streams) = self.active_streams.lock()
            && let Some(pos) = streams.iter().position(|(sid, _)| *sid == self.id)
        {
            let (_, s) = streams.swap_remove(pos);
            drop(s);
        }
        let (lock, cv) = &*self.active_count;
        if let Ok(mut count) = lock.lock() {
            *count = count.saturating_sub(1);
            if *count == 0 {
                cv.notify_all();
            }
        }
    }
}

fn accept_loop(
    listener: TcpListener,
    rpc_pool: Arc<RpcWorkerPool>,
    stop: Arc<AtomicBool>,
    active_streams: Arc<Mutex<Vec<(u64, TcpStream)>>>,
) {
    let active_count = Arc::new((Mutex::new(0usize), Condvar::new()));
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let mut next_conn_id = 1u64;

    for incoming in listener.incoming() {
        if stop.load(Ordering::Acquire) {
            break;
        }
        reap_finished_workers(&mut workers);
        let Ok(stream) = incoming else {
            if stop.load(Ordering::Acquire) {
                break;
            }
            continue;
        };
        let current = active_count.0.lock().map(|g| *g).unwrap_or(0);
        if current >= MAX_CONCURRENT_CONNS {
            drop(stream);
            continue;
        }
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(CONN_READ_TIMEOUT));
        let _ = stream.set_write_timeout(Some(CONN_WRITE_TIMEOUT));

        let conn_id = next_conn_id;
        next_conn_id = next_conn_id.wrapping_add(1);
        if let Ok(cloned) = stream.try_clone()
            && let Ok(mut streams) = active_streams.lock()
        {
            streams.push((conn_id, cloned));
        }
        if let Ok(mut count) = active_count.0.lock() {
            *count += 1;
        }
        let guard = ConnGuard {
            id: conn_id,
            active_streams: Arc::clone(&active_streams),
            active_count: Arc::clone(&active_count),
        };
        let conn_pool = Arc::clone(&rpc_pool);
        let worker_stop = Arc::clone(&stop);
        match thread::Builder::new()
            .name("plugged-in-nfs-conn".into())
            .spawn(move || {
                let _guard = guard;
                serve_connection(stream, &conn_pool, &worker_stop);
            }) {
            Ok(handle) => workers.push(handle),
            Err(_) => {
                // `guard` drops here and removes the socket / decrements `active_count`.
            }
        }
    }

    // Ensure every remaining client socket is woken and wait only up to SHUTDOWN_JOIN_TIMEOUT.
    shutdown_all_streams(&active_streams);
    let (lock, cv) = &*active_count;
    let deadline = Instant::now() + SHUTDOWN_JOIN_TIMEOUT;
    if let Ok(mut count) = lock.lock() {
        while *count > 0 {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            match cv.wait_timeout(count, remaining) {
                Ok((guard, _)) => count = guard,
                Err(_) => break,
            }
        }
    }
    reap_finished_workers(&mut workers);
}

fn reap_finished_workers(workers: &mut Vec<JoinHandle<()>>) {
    let mut i = 0;
    while i < workers.len() {
        if workers[i].is_finished() {
            let h = workers.swap_remove(i);
            let _ = h.join();
        } else {
            i += 1;
        }
    }
}

fn serve_connection(mut stream: TcpStream, pool: &RpcWorkerPool, stop: &Arc<AtomicBool>) {
    let Ok(writer_stream) = stream.try_clone() else {
        return;
    };
    let writer = Arc::new(Mutex::new(writer_stream));
    while !stop.load(Ordering::Acquire) {
        let msg = match read_rpc_record(&mut stream, stop) {
            Ok(Some(buf)) => buf,
            Ok(None) | Err(_) => return,
        };
        let job = RpcJob {
            msg,
            writer: Arc::clone(&writer),
            stop: Arc::clone(stop),
        };
        if !pool.push(job) {
            return;
        }
    }
}

fn read_exact_interruptible(
    stream: &mut TcpStream,
    buf: &mut [u8],
    stop: &AtomicBool,
) -> std::io::Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        if stop.load(Ordering::Acquire) {
            return Ok(false);
        }
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Ok(false),
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                continue;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn read_rpc_record(stream: &mut TcpStream, stop: &AtomicBool) -> std::io::Result<Option<Vec<u8>>> {
    let mut msg = Vec::new();
    let mut hdr = [0u8; 4];
    loop {
        if !read_exact_interruptible(stream, &mut hdr, stop)? {
            return Ok(None);
        }
        let raw = u32::from_be_bytes(hdr);
        let last = (raw & RECORD_LAST_FRAG_BIT) != 0;
        let frag_len = (raw & RECORD_FRAG_LEN_MASK) as usize;
        if msg.len().saturating_add(frag_len) > MAX_RPC_MESSAGE_BYTES {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "RPC record exceeds MAX_RPC_MESSAGE_BYTES",
            ));
        }
        let start = msg.len();
        msg.resize(start + frag_len, 0);
        if !read_exact_interruptible(stream, &mut msg[start..], stop)? {
            return Ok(None);
        }
        if last {
            return Ok(Some(msg));
        }
    }
}

fn write_rpc_record(stream: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidData, "RPC reply exceeds u32 length"))?;
    let hdr = (RECORD_LAST_FRAG_BIT | len).to_be_bytes();
    stream.write_all(&hdr)?;
    stream.write_all(payload)?;
    Ok(())
}

// --- Minimal XDR codec helpers ---

struct XdrReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> XdrReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u32(&mut self) -> Option<u32> {
        let end = self.pos.checked_add(4)?;
        let bytes: [u8; 4] = self.buf.get(self.pos..end)?.try_into().ok()?;
        self.pos = end;
        Some(u32::from_be_bytes(bytes))
    }

    fn read_u64(&mut self) -> Option<u64> {
        let end = self.pos.checked_add(8)?;
        let bytes: [u8; 8] = self.buf.get(self.pos..end)?.try_into().ok()?;
        self.pos = end;
        Some(u64::from_be_bytes(bytes))
    }

    fn read_opaque(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.read_u32()?).ok()?;
        let end = self.pos.checked_add(len)?;
        let slice = self.buf.get(self.pos..end)?;
        let pad = (4 - (len % 4)) % 4;
        self.pos = end.checked_add(pad)?;
        if self.pos > self.buf.len() {
            return None;
        }
        Some(slice)
    }

    fn read_string(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.read_opaque()?).ok()
    }

    fn read_fh_handle(&mut self) -> Result<u64, u32> {
        let raw = self.read_opaque().ok_or(NFS3ERR_BADHANDLE)?;
        let bytes: [u8; 8] = raw.try_into().map_err(|_| NFS3ERR_BADHANDLE)?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn skip_fixed(&mut self, len: usize) -> Option<()> {
        let end = self.pos.checked_add(len)?;
        if end > self.buf.len() {
            return None;
        }
        self.pos = end;
        Some(())
    }

    fn rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }
}

struct XdrWriter {
    buf: Vec<u8>,
}

impl XdrWriter {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(128),
        }
    }

    fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_bool(&mut self, v: bool) {
        self.write_u32(u32::from(v));
    }

    fn write_opaque(&mut self, data: &[u8]) {
        self.write_u32(data.len() as u32);
        self.buf.extend_from_slice(data);
        let pad = (4 - (data.len() % 4)) % 4;
        if pad != 0 {
            self.buf.resize(self.buf.len() + pad, 0);
        }
    }

    fn write_string(&mut self, s: &str) {
        self.write_opaque(s.as_bytes());
    }

    fn write_fh(&mut self, handle: u64) {
        self.write_opaque(&handle.to_be_bytes());
    }

    fn write_fixed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn write_fattr3(&mut self, entry: &LazyFsEntry, uid: u32, gid: u32) {
        let (ftype, mode, nlink, size) = if entry.is_dir {
            (NF3DIR, 0o555_u32, 2_u32, 0_u64)
        } else {
            (NF3REG, 0o444_u32, 1_u32, entry.size_bytes)
        };
        let sec = entry.mtime_unix_s.min(u32::MAX as u64) as u32;
        self.write_u32(ftype);
        self.write_u32(mode);
        self.write_u32(nlink);
        self.write_u32(uid);
        self.write_u32(gid);
        self.write_u64(size);
        self.write_u64(size);
        self.write_u32(0); // rdev.specdata1
        self.write_u32(0); // rdev.specdata2
        self.write_u64(VIRTUAL_FSID);
        self.write_u64(entry.handle);
        // atime, mtime, ctime
        for _ in 0..3 {
            self.write_u32(sec);
            self.write_u32(0);
        }
    }

    fn write_post_op_attr(&mut self, entry: Option<&LazyFsEntry>, uid: u32, gid: u32) {
        match entry {
            Some(e) => {
                self.write_bool(true);
                self.write_fattr3(e, uid, gid);
            }
            None => self.write_bool(false),
        }
    }

    fn write_empty_wcc_data(&mut self) {
        self.write_bool(false); // before: pre_op_attr
        self.write_bool(false); // after: post_op_attr
    }

    fn finish(self) -> Vec<u8> {
        self.buf
    }
}

fn xdr_pad_len(len: usize) -> usize {
    (4 - (len % 4)) % 4
}

fn rpc_accepted_reply(xid: u32, accept_stat: u32) -> XdrWriter {
    let mut w = XdrWriter::new();
    w.write_u32(xid);
    w.write_u32(RPC_REPLY);
    w.write_u32(MSG_ACCEPTED);
    w.write_u32(AUTH_NULL); // verf.flavor
    w.write_u32(0); // verf.body.len
    w.write_u32(accept_stat);
    w
}

fn rpc_version_mismatch_reply(xid: u32) -> Vec<u8> {
    let mut w = XdrWriter::new();
    w.write_u32(xid);
    w.write_u32(RPC_REPLY);
    w.write_u32(MSG_DENIED);
    w.write_u32(RPC_MISMATCH);
    w.write_u32(RPC_VERS);
    w.write_u32(RPC_VERS);
    w.finish()
}

fn dispatch_rpc_message(msg: &[u8], ctx: &ServerContext) -> Option<Vec<u8>> {
    let mut r = XdrReader::new(msg);
    let xid = r.read_u32()?;
    let mtype = r.read_u32()?;
    if mtype != RPC_CALL {
        return None;
    }
    let rpcvers = r.read_u32()?;
    if rpcvers != RPC_VERS {
        return Some(rpc_version_mismatch_reply(xid));
    }
    let prog = r.read_u32()?;
    let vers = r.read_u32()?;
    let proc_num = r.read_u32()?;
    // Skip cred and verf (`flavor: u32` + `body: opaque`).
    for _ in 0..2 {
        let _flavor = r.read_u32()?;
        let _body = r.read_opaque()?;
    }
    let args = r.rest();

    match prog {
        MOUNT_PROG => {
            if vers != MOUNT_VERS {
                let mut w = rpc_accepted_reply(xid, ACCEPT_PROG_MISMATCH);
                w.write_u32(MOUNT_VERS);
                w.write_u32(MOUNT_VERS);
                return Some(w.finish());
            }
            Some(handle_mount(xid, proc_num, args))
        }
        NFS_PROG => {
            if vers != NFS_VERS {
                let mut w = rpc_accepted_reply(xid, ACCEPT_PROG_MISMATCH);
                w.write_u32(NFS_VERS);
                w.write_u32(NFS_VERS);
                return Some(w.finish());
            }
            Some(handle_nfs(xid, proc_num, args, ctx))
        }
        _ => Some(rpc_accepted_reply(xid, ACCEPT_PROG_UNAVAIL).finish()),
    }
}

fn handle_mount(xid: u32, proc_num: u32, args: &[u8]) -> Vec<u8> {
    let mut r = XdrReader::new(args);
    match proc_num {
        MOUNTPROC3_NULL | MOUNTPROC3_UMNTALL => rpc_accepted_reply(xid, ACCEPT_SUCCESS).finish(),
        MOUNTPROC3_MNT => {
            let Some(path) = r.read_string() else {
                return rpc_accepted_reply(xid, ACCEPT_GARBAGE_ARGS).finish();
            };
            let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
            if path == "/" || path.is_empty() {
                w.write_u32(MNT3_OK);
                w.write_fh(LAZY_FS_ROOT_HANDLE);
                // auth_flavors = [AUTH_NULL]
                w.write_u32(1);
                w.write_u32(AUTH_NULL);
            } else {
                w.write_u32(MNT3ERR_NOENT);
            }
            w.finish()
        }
        MOUNTPROC3_UMNT => {
            if r.read_string().is_none() {
                return rpc_accepted_reply(xid, ACCEPT_GARBAGE_ARGS).finish();
            }
            rpc_accepted_reply(xid, ACCEPT_SUCCESS).finish()
        }
        MOUNTPROC3_EXPORT => {
            let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
            w.write_bool(true); // value_follows
            w.write_string("/");
            w.write_bool(false); // groups = empty
            w.write_bool(false); // next = null
            w.finish()
        }
        _ => rpc_accepted_reply(xid, ACCEPT_PROC_UNAVAIL).finish(),
    }
}

fn spotlight_blocker_entry() -> LazyFsEntry {
    LazyFsEntry {
        handle: SPOTLIGHT_BLOCKER_HANDLE,
        parent_handle: LAZY_FS_ROOT_HANDLE,
        name: SPOTLIGHT_BLOCKER_NAME.to_string(),
        size_bytes: 0,
        is_dir: false,
        mtime_unix_s: 0,
    }
}

fn stat_entry_fresh(ctx: &ServerContext, handle: u64) -> Result<LazyFsEntry, LazyFsError> {
    if handle == SPOTLIGHT_BLOCKER_HANDLE {
        return Ok(spotlight_blocker_entry());
    }
    match ctx.backend.stat(handle) {
        Ok(entry) => {
            ctx.cache_entry(&entry);
            Ok(entry)
        }
        Err(err) => {
            ctx.evict_entry(handle);
            Err(err)
        }
    }
}

fn stat_entry(ctx: &ServerContext, handle: u64) -> Result<LazyFsEntry, LazyFsError> {
    if handle == SPOTLIGHT_BLOCKER_HANDLE {
        return Ok(spotlight_blocker_entry());
    }
    if let Some(cached) = ctx.cached_entry(handle) {
        return Ok(cached);
    }
    stat_entry_fresh(ctx, handle)
}

fn map_fs_error_to_nfs3(err: &LazyFsError) -> u32 {
    match err {
        LazyFsError::NotFound => NFS3ERR_NOENT,
        LazyFsError::NotADirectory => NFS3ERR_NOTDIR,
        LazyFsError::IsADirectory => NFS3ERR_ISDIR,
        LazyFsError::PermissionDenied => NFS3ERR_ACCES,
        LazyFsError::OutOfBounds => NFS3ERR_INVAL,
        LazyFsError::Io(_) => NFS3ERR_IO,
        LazyFsError::Revoked => NFS3ERR_STALE,
    }
}

fn list_dir_entries_with_dots(
    ctx: &ServerContext,
    dir: &LazyFsEntry,
) -> Result<Vec<LazyFsEntry>, LazyFsError> {
    let parent_handle = if dir.handle == LAZY_FS_ROOT_HANDLE || dir.parent_handle == 0 {
        LAZY_FS_ROOT_HANDLE
    } else {
        dir.parent_handle
    };
    let mut entries = Vec::new();
    entries.push(LazyFsEntry {
        handle: dir.handle,
        parent_handle,
        name: ".".to_string(),
        size_bytes: 0,
        is_dir: true,
        mtime_unix_s: dir.mtime_unix_s,
    });
    let parent_mtime = if parent_handle == dir.handle {
        dir.mtime_unix_s
    } else {
        stat_entry(ctx, parent_handle)
            .map(|e| e.mtime_unix_s)
            .unwrap_or(0)
    };
    entries.push(LazyFsEntry {
        handle: parent_handle,
        parent_handle: LAZY_FS_ROOT_HANDLE,
        name: "..".to_string(),
        size_bytes: 0,
        is_dir: true,
        mtime_unix_s: parent_mtime,
    });
    for child in ctx.backend.readdir(dir.handle)? {
        if child.name == "." || child.name == ".." {
            continue;
        }
        // Keep the synthetic Spotlight blocker hidden from normal directory listings.
        if dir.handle == LAZY_FS_ROOT_HANDLE && child.name == SPOTLIGHT_BLOCKER_NAME {
            continue;
        }
        ctx.cache_entry(&child);
        entries.push(child);
    }
    Ok(entries)
}

fn handle_nfs(xid: u32, proc_num: u32, args: &[u8], ctx: &ServerContext) -> Vec<u8> {
    let mut r = XdrReader::new(args);
    match proc_num {
        NFSPROC3_NULL => rpc_accepted_reply(xid, ACCEPT_SUCCESS).finish(),
        NFSPROC3_GETATTR => handle_getattr(xid, &mut r, ctx),
        NFSPROC3_LOOKUP => handle_lookup(xid, &mut r, ctx),
        NFSPROC3_ACCESS => handle_access(xid, &mut r, ctx),
        NFSPROC3_READ => handle_read(xid, &mut r, ctx),
        NFSPROC3_READDIR => handle_readdir(xid, &mut r, ctx),
        NFSPROC3_READDIRPLUS => handle_readdirplus(xid, &mut r, ctx),
        NFSPROC3_FSSTAT => handle_fsstat(xid, &mut r, ctx),
        NFSPROC3_FSINFO => handle_fsinfo(xid, &mut r, ctx),
        NFSPROC3_PATHCONF => handle_pathconf(xid, &mut r, ctx),
        NFSPROC3_READLINK => {
            let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
            w.write_u32(NFS3ERR_NOTSUPP);
            w.write_bool(false);
            w.finish()
        }
        // Mutating procedures: always read-only (`NFS3ERR_ROFS`).
        NFSPROC3_SETATTR | NFSPROC3_WRITE | NFSPROC3_CREATE | NFSPROC3_MKDIR | NFSPROC3_SYMLINK
        | NFSPROC3_MKNOD | NFSPROC3_REMOVE | NFSPROC3_RMDIR | NFSPROC3_COMMIT => {
            let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
            w.write_u32(NFS3ERR_ROFS);
            w.write_empty_wcc_data();
            w.finish()
        }
        NFSPROC3_RENAME => {
            let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
            w.write_u32(NFS3ERR_ROFS);
            w.write_empty_wcc_data(); // fromdir_wcc
            w.write_empty_wcc_data(); // todir_wcc
            w.finish()
        }
        NFSPROC3_LINK => {
            let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
            w.write_u32(NFS3ERR_ROFS);
            w.write_bool(false); // file_attributes
            w.write_empty_wcc_data(); // linkdir_wcc
            w.finish()
        }
        _ => rpc_accepted_reply(xid, ACCEPT_PROC_UNAVAIL).finish(),
    }
}

fn handle_getattr(xid: u32, r: &mut XdrReader<'_>, ctx: &ServerContext) -> Vec<u8> {
    let handle = match r.read_fh_handle() {
        Ok(h) => h,
        Err(status) => {
            let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
            w.write_u32(status);
            return w.finish();
        }
    };
    let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
    // Always query the backend in GETATTR so revoked handles and size changes are never masked.
    match stat_entry_fresh(ctx, handle) {
        Ok(entry) => {
            w.write_u32(NFS3_OK);
            w.write_fattr3(&entry, ctx.uid, ctx.gid);
        }
        Err(err) => {
            let code = if matches!(err, LazyFsError::NotFound | LazyFsError::Revoked) {
                NFS3ERR_STALE
            } else {
                map_fs_error_to_nfs3(&err)
            };
            w.write_u32(code);
        }
    }
    w.finish()
}

fn handle_lookup(xid: u32, r: &mut XdrReader<'_>, ctx: &ServerContext) -> Vec<u8> {
    let dir_handle = match r.read_fh_handle() {
        Ok(h) => h,
        Err(status) => {
            let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
            w.write_u32(status);
            w.write_bool(false);
            return w.finish();
        }
    };
    let Some(name) = r.read_string() else {
        return rpc_accepted_reply(xid, ACCEPT_GARBAGE_ARGS).finish();
    };
    let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
    let dir_entry = match stat_entry(ctx, dir_handle) {
        Ok(d) => d,
        Err(err) => {
            w.write_u32(map_fs_error_to_nfs3(&err));
            w.write_bool(false);
            return w.finish();
        }
    };
    if !dir_entry.is_dir {
        w.write_u32(NFS3ERR_NOTDIR);
        w.write_post_op_attr(Some(&dir_entry), ctx.uid, ctx.gid);
        return w.finish();
    }
    let resolved = if name == "." {
        Ok(dir_entry.clone())
    } else if name == ".." {
        let parent_handle =
            if dir_entry.handle == LAZY_FS_ROOT_HANDLE || dir_entry.parent_handle == 0 {
                LAZY_FS_ROOT_HANDLE
            } else {
                dir_entry.parent_handle
            };
        stat_entry(ctx, parent_handle)
    } else if dir_entry.handle == LAZY_FS_ROOT_HANDLE && name == SPOTLIGHT_BLOCKER_NAME {
        Ok(spotlight_blocker_entry())
    } else {
        ctx.backend.lookup(dir_entry.handle, name)
    };
    match resolved {
        Ok(entry) => {
            ctx.cache_entry(&entry);
            w.write_u32(NFS3_OK);
            w.write_fh(entry.handle);
            w.write_post_op_attr(Some(&entry), ctx.uid, ctx.gid);
            w.write_post_op_attr(Some(&dir_entry), ctx.uid, ctx.gid);
        }
        Err(err) => {
            w.write_u32(map_fs_error_to_nfs3(&err));
            w.write_post_op_attr(Some(&dir_entry), ctx.uid, ctx.gid);
        }
    }
    w.finish()
}

fn handle_access(xid: u32, r: &mut XdrReader<'_>, ctx: &ServerContext) -> Vec<u8> {
    let handle = match r.read_fh_handle() {
        Ok(h) => h,
        Err(status) => {
            let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
            w.write_u32(status);
            w.write_bool(false);
            return w.finish();
        }
    };
    let Some(requested) = r.read_u32() else {
        return rpc_accepted_reply(xid, ACCEPT_GARBAGE_ARGS).finish();
    };
    let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
    // Always query the backend in GETATTR so revoked handles and size changes are never masked.
    match stat_entry_fresh(ctx, handle) {
        Ok(entry) => {
            // Read-only: mask out MODIFY | EXTEND | DELETE (RFC 1813 §3.3.4: directories use
            // ACCESS3_READ | ACCESS3_LOOKUP, not ACCESS3_EXECUTE).
            let mask = if entry.is_dir {
                ACCESS3_READ | ACCESS3_LOOKUP
            } else {
                ACCESS3_READ
            };
            w.write_u32(NFS3_OK);
            w.write_post_op_attr(Some(&entry), ctx.uid, ctx.gid);
            w.write_u32(requested & mask);
        }
        Err(err) => {
            w.write_u32(map_fs_error_to_nfs3(&err));
            w.write_bool(false);
        }
    }
    w.finish()
}

fn handle_read(xid: u32, r: &mut XdrReader<'_>, ctx: &ServerContext) -> Vec<u8> {
    let handle = match r.read_fh_handle() {
        Ok(h) => h,
        Err(status) => {
            let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
            w.write_u32(status);
            w.write_bool(false);
            return w.finish();
        }
    };
    let (Some(offset), Some(count)) = (r.read_u64(), r.read_u32()) else {
        return rpc_accepted_reply(xid, ACCEPT_GARBAGE_ARGS).finish();
    };
    let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
    let clamped = count.min(NFS_LOOPBACK_RTMAX);
    let (mut entry, used_cache) = match ctx.cached_entry(handle) {
        Some(cached) => (cached, true),
        None => match stat_entry_fresh(ctx, handle) {
            Ok(e) => (e, false),
            Err(err) => {
                w.write_u32(map_fs_error_to_nfs3(&err));
                w.write_bool(false);
                return w.finish();
            }
        },
    };
    if used_cache && offset.saturating_add(u64::from(clamped)) >= entry.size_bytes {
        // Revalidate near/past the cached EOF so a grown file never hits premature EOF.
        entry = match stat_entry_fresh(ctx, handle) {
            Ok(fresh) => fresh,
            Err(err) => {
                w.write_u32(map_fs_error_to_nfs3(&err));
                w.write_bool(false);
                return w.finish();
            }
        };
    }
    if entry.is_dir {
        w.write_u32(NFS3ERR_ISDIR);
        w.write_post_op_attr(Some(&entry), ctx.uid, ctx.gid);
        return w.finish();
    }
    if handle == SPOTLIGHT_BLOCKER_HANDLE || clamped == 0 || offset >= entry.size_bytes {
        let eof = offset >= entry.size_bytes || handle == SPOTLIGHT_BLOCKER_HANDLE;
        w.write_u32(NFS3_OK);
        w.write_post_op_attr(Some(&entry), ctx.uid, ctx.gid);
        w.write_u32(0); // count
        w.write_bool(eof);
        w.write_opaque(&[]);
        return w.finish();
    }
    match ctx.backend.read_range(handle, offset, clamped) {
        Ok(mut data) => {
            data.truncate(clamped as usize);
            if offset.saturating_add(data.len() as u64) > entry.size_bytes {
                ctx.evict_entry(handle);
                entry = match stat_entry_fresh(ctx, handle) {
                    Ok(fresh) => fresh,
                    Err(err) => {
                        w.write_u32(map_fs_error_to_nfs3(&err));
                        w.write_bool(false);
                        return w.finish();
                    }
                };
            }
            let eof =
                data.is_empty() || offset.saturating_add(data.len() as u64) >= entry.size_bytes;
            w.write_u32(NFS3_OK);
            w.write_post_op_attr(Some(&entry), ctx.uid, ctx.gid);
            w.write_u32(data.len() as u32);
            w.write_bool(eof);
            w.write_opaque(&data);
        }
        Err(err) => {
            ctx.evict_entry(handle);
            w.write_u32(map_fs_error_to_nfs3(&err));
            w.write_post_op_attr(Some(&entry), ctx.uid, ctx.gid);
        }
    }
    w.finish()
}

fn handle_readdir(xid: u32, r: &mut XdrReader<'_>, ctx: &ServerContext) -> Vec<u8> {
    let dir_handle = match r.read_fh_handle() {
        Ok(h) => h,
        Err(status) => {
            let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
            w.write_u32(status);
            w.write_bool(false);
            return w.finish();
        }
    };
    let Some(cookie) = r.read_u64() else {
        return rpc_accepted_reply(xid, ACCEPT_GARBAGE_ARGS).finish();
    };
    if r.skip_fixed(8).is_none() {
        return rpc_accepted_reply(xid, ACCEPT_GARBAGE_ARGS).finish();
    }
    let Some(count) = r.read_u32() else {
        return rpc_accepted_reply(xid, ACCEPT_GARBAGE_ARGS).finish();
    };

    let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
    let dir_entry = match stat_entry(ctx, dir_handle) {
        Ok(d) => d,
        Err(err) => {
            w.write_u32(map_fs_error_to_nfs3(&err));
            w.write_bool(false);
            return w.finish();
        }
    };
    if !dir_entry.is_dir {
        w.write_u32(NFS3ERR_NOTDIR);
        w.write_post_op_attr(Some(&dir_entry), ctx.uid, ctx.gid);
        return w.finish();
    }
    let entries = match list_dir_entries_with_dots(ctx, &dir_entry) {
        Ok(list) => list,
        Err(err) => {
            w.write_u32(map_fs_error_to_nfs3(&err));
            w.write_post_op_attr(Some(&dir_entry), ctx.uid, ctx.gid);
            return w.finish();
        }
    };

    let max_bytes = count.min(NFS_LOOPBACK_RTMAX) as usize;
    if max_bytes < READDIR_FIXED_OVERHEAD {
        w.write_u32(NFS3ERR_TOOSMALL);
        w.write_post_op_attr(Some(&dir_entry), ctx.uid, ctx.gid);
        return w.finish();
    }
    let budget = max_bytes - READDIR_FIXED_OVERHEAD;
    let mut used = 0usize;
    let mut to_emit: Vec<(u64, &LazyFsEntry)> = Vec::new();
    let mut eof = true;

    for (idx, entry) in entries.iter().enumerate() {
        let entry_cookie = (idx as u64) + 1;
        if entry_cookie <= cookie {
            continue;
        }
        // value_follows(4) + fileid(8) + name_len(4) + name + pad + cookie(8).
        let encoded_len = 24 + entry.name.len() + xdr_pad_len(entry.name.len());
        if to_emit.is_empty() && encoded_len > budget {
            // RFC 1813 §3.3.16: cannot fit even the first entry within `count`.
            w.write_u32(NFS3ERR_TOOSMALL);
            w.write_post_op_attr(Some(&dir_entry), ctx.uid, ctx.gid);
            return w.finish();
        }
        if used.saturating_add(encoded_len) > budget {
            eof = false;
            break;
        }
        to_emit.push((entry_cookie, entry));
        used = used.saturating_add(encoded_len);
    }

    w.write_u32(NFS3_OK);
    w.write_post_op_attr(Some(&dir_entry), ctx.uid, ctx.gid);
    w.write_fixed(&COOKIEVERF_ZERO);
    for (entry_cookie, entry) in to_emit {
        w.write_bool(true);
        w.write_u64(entry.handle);
        w.write_string(&entry.name);
        w.write_u64(entry_cookie);
    }
    w.write_bool(false); // end of entry list
    w.write_bool(eof);
    w.finish()
}

fn handle_readdirplus(xid: u32, r: &mut XdrReader<'_>, ctx: &ServerContext) -> Vec<u8> {
    let dir_handle = match r.read_fh_handle() {
        Ok(h) => h,
        Err(status) => {
            let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
            w.write_u32(status);
            w.write_bool(false);
            return w.finish();
        }
    };
    let Some(cookie) = r.read_u64() else {
        return rpc_accepted_reply(xid, ACCEPT_GARBAGE_ARGS).finish();
    };
    if r.skip_fixed(8).is_none() {
        return rpc_accepted_reply(xid, ACCEPT_GARBAGE_ARGS).finish();
    }
    let (Some(dircount), Some(maxcount)) = (r.read_u32(), r.read_u32()) else {
        return rpc_accepted_reply(xid, ACCEPT_GARBAGE_ARGS).finish();
    };

    let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
    let dir_entry = match stat_entry(ctx, dir_handle) {
        Ok(d) => d,
        Err(err) => {
            w.write_u32(map_fs_error_to_nfs3(&err));
            w.write_bool(false);
            return w.finish();
        }
    };
    if !dir_entry.is_dir {
        w.write_u32(NFS3ERR_NOTDIR);
        w.write_post_op_attr(Some(&dir_entry), ctx.uid, ctx.gid);
        return w.finish();
    }
    let entries = match list_dir_entries_with_dots(ctx, &dir_entry) {
        Ok(list) => list,
        Err(err) => {
            w.write_u32(map_fs_error_to_nfs3(&err));
            w.write_post_op_attr(Some(&dir_entry), ctx.uid, ctx.gid);
            return w.finish();
        }
    };

    let max_bytes = maxcount.min(NFS_LOOPBACK_RTMAX) as usize;
    if max_bytes < READDIR_FIXED_OVERHEAD {
        w.write_u32(NFS3ERR_TOOSMALL);
        w.write_post_op_attr(Some(&dir_entry), ctx.uid, ctx.gid);
        return w.finish();
    }
    let max_budget = max_bytes - READDIR_FIXED_OVERHEAD;
    let dir_budget = dircount.min(NFS_LOOPBACK_RTMAX) as usize;
    let mut used_max = 0usize;
    let mut used_dir = 0usize;
    let mut to_emit: Vec<(u64, &LazyFsEntry)> = Vec::new();
    let mut eof = true;

    for (idx, entry) in entries.iter().enumerate() {
        let entry_cookie = (idx as u64) + 1;
        if entry_cookie <= cookie {
            continue;
        }
        let dir_part_len = 24 + entry.name.len() + xdr_pad_len(entry.name.len());
        // post_op_attr(4 + 84 = 88) + post_op_fh3(4 + 4 + 8 = 16) = 104 bytes.
        let full_len = dir_part_len + 104;
        if to_emit.is_empty() && (full_len > max_budget || dir_part_len > dir_budget) {
            // RFC 1813 §3.3.17: cannot fit even the first entry within `maxcount` / `dircount`.
            w.write_u32(NFS3ERR_TOOSMALL);
            w.write_post_op_attr(Some(&dir_entry), ctx.uid, ctx.gid);
            return w.finish();
        }
        if used_max.saturating_add(full_len) > max_budget
            || used_dir.saturating_add(dir_part_len) > dir_budget
        {
            eof = false;
            break;
        }
        to_emit.push((entry_cookie, entry));
        used_max = used_max.saturating_add(full_len);
        used_dir = used_dir.saturating_add(dir_part_len);
    }

    w.write_u32(NFS3_OK);
    w.write_post_op_attr(Some(&dir_entry), ctx.uid, ctx.gid);
    w.write_fixed(&COOKIEVERF_ZERO);
    for (entry_cookie, entry) in to_emit {
        w.write_bool(true);
        w.write_u64(entry.handle);
        w.write_string(&entry.name);
        w.write_u64(entry_cookie);
        w.write_post_op_attr(Some(entry), ctx.uid, ctx.gid);
        w.write_bool(true); // handle_follows
        w.write_fh(entry.handle);
    }
    w.write_bool(false); // end of entry list
    w.write_bool(eof);
    w.finish()
}

fn handle_fsstat(xid: u32, r: &mut XdrReader<'_>, ctx: &ServerContext) -> Vec<u8> {
    let handle = match r.read_fh_handle() {
        Ok(h) => h,
        Err(status) => {
            let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
            w.write_u32(status);
            w.write_bool(false);
            return w.finish();
        }
    };
    let attr = stat_entry(ctx, handle).ok();
    let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
    w.write_u32(NFS3_OK);
    w.write_post_op_attr(attr.as_ref(), ctx.uid, ctx.gid);
    w.write_u64(VIRTUAL_TOTAL_BYTES); // tbytes
    w.write_u64(0); // fbytes (read-only)
    w.write_u64(0); // abytes (read-only)
    w.write_u64(VIRTUAL_TOTAL_FILES); // tfiles
    w.write_u64(0); // ffiles
    w.write_u64(0); // afiles
    w.write_u32(0); // invarsec
    w.finish()
}

fn handle_fsinfo(xid: u32, r: &mut XdrReader<'_>, ctx: &ServerContext) -> Vec<u8> {
    let handle = match r.read_fh_handle() {
        Ok(h) => h,
        Err(status) => {
            let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
            w.write_u32(status);
            w.write_bool(false);
            return w.finish();
        }
    };
    let attr = stat_entry(ctx, handle).ok();
    let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
    w.write_u32(NFS3_OK);
    w.write_post_op_attr(attr.as_ref(), ctx.uid, ctx.gid);
    w.write_u32(NFS_LOOPBACK_RTMAX); // rtmax
    w.write_u32(NFS_LOOPBACK_RTPREF); // rtpref
    w.write_u32(4096); // rtmult
    w.write_u32(0); // wtmax (read-only)
    w.write_u32(0); // wtpref
    w.write_u32(0); // wtmult
    w.write_u32(NFS_LOOPBACK_RTPREF); // dtpref
    w.write_u64(MAX_VIRTUAL_FILESIZE); // maxfilesize
    w.write_u32(1); // time_delta.seconds
    w.write_u32(0); // time_delta.nseconds
    w.write_u32(FSF3_HOMOGENEOUS);
    w.finish()
}

fn handle_pathconf(xid: u32, r: &mut XdrReader<'_>, ctx: &ServerContext) -> Vec<u8> {
    let handle = match r.read_fh_handle() {
        Ok(h) => h,
        Err(status) => {
            let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
            w.write_u32(status);
            w.write_bool(false);
            return w.finish();
        }
    };
    let attr = stat_entry(ctx, handle).ok();
    let mut w = rpc_accepted_reply(xid, ACCEPT_SUCCESS);
    w.write_u32(NFS3_OK);
    w.write_post_op_attr(attr.as_ref(), ctx.uid, ctx.gid);
    w.write_u32(1); // linkmax
    w.write_u32(255); // name_max
    w.write_bool(true); // no_trunc
    w.write_bool(true); // chown_restricted
    w.write_bool(false); // case_insensitive
    w.write_bool(true); // case_preserving
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, AtomicUsize};

    const ONE_GIB: u64 = 1024 * 1024 * 1024;
    const HALF_GIB: u64 = 512 * 1024 * 1024;
    const DEMO_HANDLE: u64 = 2;

    fn pattern_byte(offset: u64) -> u8 {
        ((offset.wrapping_mul(31) ^ (offset >> 11) ^ 0xA5) & 0xFF) as u8
    }

    struct CountingLazyFs {
        read_calls: Arc<AtomicUsize>,
        bytes_read: Arc<AtomicU64>,
        extra_files: Vec<LazyFsEntry>,
    }

    impl CountingLazyFs {
        fn new(
            read_calls: Arc<AtomicUsize>,
            bytes_read: Arc<AtomicU64>,
            extra_files: Vec<LazyFsEntry>,
        ) -> Self {
            Self {
                read_calls,
                bytes_read,
                extra_files,
            }
        }

        fn root() -> LazyFsEntry {
            LazyFsEntry {
                handle: LAZY_FS_ROOT_HANDLE,
                parent_handle: LAZY_FS_ROOT_HANDLE,
                name: String::new(),
                size_bytes: 0,
                is_dir: true,
                mtime_unix_s: 1_700_000_000,
            }
        }

        fn demo_file() -> LazyFsEntry {
            LazyFsEntry {
                handle: DEMO_HANDLE,
                parent_handle: LAZY_FS_ROOT_HANDLE,
                name: "demo.bin".to_string(),
                size_bytes: ONE_GIB,
                is_dir: false,
                mtime_unix_s: 1_700_000_123,
            }
        }
    }

    impl LazyRemoteFs for CountingLazyFs {
        fn stat(&self, handle: u64) -> Result<LazyFsEntry, LazyFsError> {
            if handle == LAZY_FS_ROOT_HANDLE {
                return Ok(Self::root());
            }
            if handle == DEMO_HANDLE {
                return Ok(Self::demo_file());
            }
            self.extra_files
                .iter()
                .find(|e| e.handle == handle)
                .cloned()
                .ok_or(LazyFsError::NotFound)
        }

        fn lookup(&self, parent_handle: u64, name: &str) -> Result<LazyFsEntry, LazyFsError> {
            if parent_handle != LAZY_FS_ROOT_HANDLE {
                return Err(LazyFsError::NotFound);
            }
            if name == "demo.bin" {
                return Ok(Self::demo_file());
            }
            self.extra_files
                .iter()
                .find(|e| e.parent_handle == parent_handle && e.name == name)
                .cloned()
                .ok_or(LazyFsError::NotFound)
        }

        fn readdir(&self, dir_handle: u64) -> Result<Vec<LazyFsEntry>, LazyFsError> {
            if dir_handle != LAZY_FS_ROOT_HANDLE {
                return Err(LazyFsError::NotADirectory);
            }
            let mut out = vec![Self::demo_file()];
            out.extend(self.extra_files.iter().cloned());
            Ok(out)
        }

        fn read_range(&self, handle: u64, offset: u64, len: u32) -> Result<Vec<u8>, LazyFsError> {
            if handle != DEMO_HANDLE {
                return Err(LazyFsError::NotFound);
            }
            self.read_calls.fetch_add(1, Ordering::AcqRel);
            if offset >= ONE_GIB {
                return Ok(Vec::new());
            }
            let avail = (ONE_GIB - offset).min(u64::from(len)) as usize;
            let data: Vec<u8> = (0..avail)
                .map(|i| pattern_byte(offset + i as u64))
                .collect();
            self.bytes_read
                .fetch_add(data.len() as u64, Ordering::AcqRel);
            Ok(data)
        }
    }

    struct RpcClient {
        stream: TcpStream,
        next_xid: u32,
    }

    impl RpcClient {
        fn connect(addr: SocketAddr) -> Self {
            let stream = TcpStream::connect(addr).expect("connect loopback NFS");
            stream.set_nodelay(true).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            Self {
                stream,
                next_xid: 1,
            }
        }

        fn call(&mut self, prog: u32, vers: u32, proc_num: u32, args: &[u8]) -> Vec<u8> {
            let xid = self.next_xid;
            self.next_xid += 1;
            let mut w = XdrWriter::new();
            w.write_u32(xid);
            w.write_u32(RPC_CALL);
            w.write_u32(RPC_VERS);
            w.write_u32(prog);
            w.write_u32(vers);
            w.write_u32(proc_num);
            // AUTH_NULL cred + verf
            w.write_u32(AUTH_NULL);
            w.write_u32(0);
            w.write_u32(AUTH_NULL);
            w.write_u32(0);
            w.write_fixed(args);
            let req = w.finish();
            write_rpc_record(&mut self.stream, &req).expect("send RPC request");

            let stop = AtomicBool::new(false);
            let resp = read_rpc_record(&mut self.stream, &stop)
                .expect("read RPC reply")
                .expect("non-EOF RPC reply");
            let mut r = XdrReader::new(&resp);
            assert_eq!(r.read_u32(), Some(xid));
            assert_eq!(r.read_u32(), Some(RPC_REPLY));
            assert_eq!(r.read_u32(), Some(MSG_ACCEPTED));
            let _verf_flavor = r.read_u32().unwrap();
            let _verf_body = r.read_opaque().unwrap();
            assert_eq!(r.read_u32(), Some(ACCEPT_SUCCESS));
            r.rest().to_vec()
        }
    }

    fn skip_fattr3(r: &mut XdrReader<'_>) -> (u32, u32, u64, u64) {
        let ftype = r.read_u32().unwrap();
        let mode = r.read_u32().unwrap();
        let _nlink = r.read_u32().unwrap();
        let _uid = r.read_u32().unwrap();
        let _gid = r.read_u32().unwrap();
        let size = r.read_u64().unwrap();
        let _used = r.read_u64().unwrap();
        let _rdev1 = r.read_u32().unwrap();
        let _rdev2 = r.read_u32().unwrap();
        let _fsid = r.read_u64().unwrap();
        let fileid = r.read_u64().unwrap();
        r.skip_fixed(24).unwrap(); // atime, mtime, ctime
        (ftype, mode, size, fileid)
    }

    fn read_post_op_attr(r: &mut XdrReader<'_>) -> Option<(u32, u32, u64, u64)> {
        let follows = r.read_u32().unwrap();
        if follows == 1 {
            Some(skip_fattr3(r))
        } else {
            None
        }
    }

    #[test]
    fn nfs_loopback_end_to_end_lazy_1gib_and_rofs() {
        let read_calls = Arc::new(AtomicUsize::new(0));
        let bytes_read = Arc::new(AtomicU64::new(0));
        let fs = Arc::new(CountingLazyFs::new(
            Arc::clone(&read_calls),
            Arc::clone(&bytes_read),
            Vec::new(),
        ));
        let mut server = LoopbackNfsServer::start_with_owner(fs, 501, 20).expect("start server");
        assert!(server.addr().ip().is_loopback());

        let mut client = RpcClient::connect(server.addr());

        // MOUNT NULL + EXPORT + MNT "/"
        assert!(
            client
                .call(MOUNT_PROG, MOUNT_VERS, MOUNTPROC3_NULL, &[])
                .is_empty()
        );
        let export = client.call(MOUNT_PROG, MOUNT_VERS, MOUNTPROC3_EXPORT, &[]);
        let mut er = XdrReader::new(&export);
        assert_eq!(er.read_u32(), Some(1));
        assert_eq!(er.read_string(), Some("/"));

        let mut mnt_args = XdrWriter::new();
        mnt_args.write_string("/");
        let mnt_resp = client.call(MOUNT_PROG, MOUNT_VERS, MOUNTPROC3_MNT, &mnt_args.finish());
        let mut mr = XdrReader::new(&mnt_resp);
        assert_eq!(mr.read_u32(), Some(MNT3_OK));
        let root_fh = mr.read_fh_handle().expect("root fh");
        assert_eq!(root_fh, LAZY_FS_ROOT_HANDLE);

        // NFS3 GETATTR root
        let mut ga_args = XdrWriter::new();
        ga_args.write_fh(root_fh);
        let ga_resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_GETATTR, &ga_args.finish());
        let mut gr = XdrReader::new(&ga_resp);
        assert_eq!(gr.read_u32(), Some(NFS3_OK));
        let (ftype, mode, _sz, fileid) = skip_fattr3(&mut gr);
        assert_eq!(ftype, NF3DIR);
        assert_eq!(mode, 0o555);
        assert_eq!(fileid, LAZY_FS_ROOT_HANDLE);

        // NFS3 ACCESS masks out write bits (and omits ACCESS3_EXECUTE on dirs per RFC 1813 §3.3.4)
        let mut acc_args = XdrWriter::new();
        acc_args.write_fh(root_fh);
        acc_args.write_u32(0x003F);
        let acc_resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_ACCESS, &acc_args.finish());
        let mut ar = XdrReader::new(&acc_resp);
        assert_eq!(ar.read_u32(), Some(NFS3_OK));
        let _ = read_post_op_attr(&mut ar);
        assert_eq!(ar.read_u32(), Some(ACCESS3_READ | ACCESS3_LOOKUP));

        // NFS3 FSINFO advertises rtmax=128KiB, rtpref=64KiB, wtmax=0
        let mut fi_args = XdrWriter::new();
        fi_args.write_fh(root_fh);
        let fi_resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_FSINFO, &fi_args.finish());
        let mut fir = XdrReader::new(&fi_resp);
        assert_eq!(fir.read_u32(), Some(NFS3_OK));
        let _ = read_post_op_attr(&mut fir);
        assert_eq!(fir.read_u32(), Some(NFS_LOOPBACK_RTMAX));
        assert_eq!(fir.read_u32(), Some(NFS_LOOPBACK_RTPREF));
        let _rtmult = fir.read_u32();
        assert_eq!(fir.read_u32(), Some(0)); // wtmax

        // NFS3 LOOKUP(".metadata_never_index") returns synthetic 0-byte regular file
        let mut sp_args = XdrWriter::new();
        sp_args.write_fh(root_fh);
        sp_args.write_string(SPOTLIGHT_BLOCKER_NAME);
        let sp_resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_LOOKUP, &sp_args.finish());
        let mut spr = XdrReader::new(&sp_resp);
        assert_eq!(spr.read_u32(), Some(NFS3_OK));
        let sp_fh = spr.read_fh_handle().unwrap();
        assert_eq!(sp_fh, SPOTLIGHT_BLOCKER_HANDLE);
        let (sp_type, sp_mode, sp_size, _) = read_post_op_attr(&mut spr).unwrap();
        assert_eq!(sp_type, NF3REG);
        assert_eq!(sp_mode, 0o444);
        assert_eq!(sp_size, 0);

        // READ on ".metadata_never_index" returns EOF empty payload
        let mut sp_read_args = XdrWriter::new();
        sp_read_args.write_fh(sp_fh);
        sp_read_args.write_u64(0);
        sp_read_args.write_u32(4096);
        let sp_read_resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_READ, &sp_read_args.finish());
        let mut sprr = XdrReader::new(&sp_read_resp);
        assert_eq!(sprr.read_u32(), Some(NFS3_OK));
        let _ = read_post_op_attr(&mut sprr);
        assert_eq!(sprr.read_u32(), Some(0));
        assert_eq!(sprr.read_u32(), Some(1)); // eof
        assert_eq!(sprr.read_opaque(), Some(&[][..]));

        // NFS3 LOOKUP("demo.bin") returns 1 GiB regular file
        let mut lk_args = XdrWriter::new();
        lk_args.write_fh(root_fh);
        lk_args.write_string("demo.bin");
        let lk_resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_LOOKUP, &lk_args.finish());
        let mut lkr = XdrReader::new(&lk_resp);
        assert_eq!(lkr.read_u32(), Some(NFS3_OK));
        let demo_fh = lkr.read_fh_handle().unwrap();
        assert_eq!(demo_fh, DEMO_HANDLE);
        let (d_type, d_mode, d_size, _) = read_post_op_attr(&mut lkr).unwrap();
        assert_eq!(d_type, NF3REG);
        assert_eq!(d_mode, 0o444);
        assert_eq!(d_size, ONE_GIB);

        // NFS3 READDIR lists ".", "..", "demo.bin" and hides ".metadata_never_index"
        let mut rd_args = XdrWriter::new();
        rd_args.write_fh(root_fh);
        rd_args.write_u64(0);
        rd_args.write_fixed(&COOKIEVERF_ZERO);
        rd_args.write_u32(8192);
        let rd_resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_READDIR, &rd_args.finish());
        let mut rdr = XdrReader::new(&rd_resp);
        assert_eq!(rdr.read_u32(), Some(NFS3_OK));
        let _ = read_post_op_attr(&mut rdr);
        rdr.skip_fixed(8).unwrap();
        let mut names = Vec::new();
        while rdr.read_u32() == Some(1) {
            let _fid = rdr.read_u64().unwrap();
            names.push(rdr.read_string().unwrap().to_string());
            let _cookie = rdr.read_u64().unwrap();
        }
        assert_eq!(rdr.read_u32(), Some(1)); // eof
        assert_eq!(names, vec![".", "..", "demo.bin"]);

        // NFS3 READDIRPLUS includes post_op_attr and fh for each entry
        let mut rdp_args = XdrWriter::new();
        rdp_args.write_fh(root_fh);
        rdp_args.write_u64(0);
        rdp_args.write_fixed(&COOKIEVERF_ZERO);
        rdp_args.write_u32(4096);
        rdp_args.write_u32(8192);
        let rdp_resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_READDIRPLUS, &rdp_args.finish());
        let mut rdpr = XdrReader::new(&rdp_resp);
        assert_eq!(rdpr.read_u32(), Some(NFS3_OK));
        let _ = read_post_op_attr(&mut rdpr);
        rdpr.skip_fixed(8).unwrap();
        let mut plus_entries = Vec::new();
        while rdpr.read_u32() == Some(1) {
            let _fid = rdpr.read_u64().unwrap();
            let name = rdpr.read_string().unwrap().to_string();
            let _cookie = rdpr.read_u64().unwrap();
            let attr = read_post_op_attr(&mut rdpr).unwrap();
            assert_eq!(rdpr.read_u32(), Some(1)); // fh follows
            let fh = rdpr.read_fh_handle().unwrap();
            plus_entries.push((name, attr.2, fh));
        }
        assert_eq!(rdpr.read_u32(), Some(1)); // eof
        assert_eq!(
            plus_entries,
            vec![
                (".".to_string(), 0, LAZY_FS_ROOT_HANDLE),
                ("..".to_string(), 0, LAZY_FS_ROOT_HANDLE),
                ("demo.bin".to_string(), ONE_GIB, DEMO_HANDLE),
            ]
        );

        // Zero bytes read during MNT, GETATTR, ACCESS, FSINFO, LOOKUP, READDIR, READDIRPLUS!
        assert_eq!(read_calls.load(Ordering::Acquire), 0);
        assert_eq!(bytes_read.load(Ordering::Acquire), 0);

        // Lazy READ at offset 0 and offset 512 MiB
        for offset in [0_u64, HALF_GIB] {
            let mut r_args = XdrWriter::new();
            r_args.write_fh(demo_fh);
            r_args.write_u64(offset);
            r_args.write_u32(64);
            let r_resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_READ, &r_args.finish());
            let mut rr = XdrReader::new(&r_resp);
            assert_eq!(rr.read_u32(), Some(NFS3_OK));
            let _ = read_post_op_attr(&mut rr);
            assert_eq!(rr.read_u32(), Some(64));
            assert_eq!(rr.read_u32(), Some(0)); // eof = false
            let data = rr.read_opaque().unwrap();
            let expected: Vec<u8> = (0..64).map(|i| pattern_byte(offset + i)).collect();
            assert_eq!(data, expected.as_slice());
        }
        assert_eq!(read_calls.load(Ordering::Acquire), 2);
        assert_eq!(bytes_read.load(Ordering::Acquire), 128);

        // READ larger than rtmax is clamped to NFS_LOOPBACK_RTMAX (128 KiB)
        let mut big_r = XdrWriter::new();
        big_r.write_fh(demo_fh);
        big_r.write_u64(0);
        big_r.write_u32(NFS_LOOPBACK_RTMAX * 2);
        let big_resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_READ, &big_r.finish());
        let mut br = XdrReader::new(&big_resp);
        assert_eq!(br.read_u32(), Some(NFS3_OK));
        let _ = read_post_op_attr(&mut br);
        assert_eq!(br.read_u32(), Some(NFS_LOOPBACK_RTMAX));

        // Mutating WRITE returns NFS3ERR_ROFS
        let mut wr_args = XdrWriter::new();
        wr_args.write_fh(demo_fh);
        wr_args.write_u64(0);
        wr_args.write_u32(4);
        wr_args.write_u32(2); // FILE_SYNC
        wr_args.write_opaque(b"nope");
        let wr_resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_WRITE, &wr_args.finish());
        let mut wrr = XdrReader::new(&wr_resp);
        assert_eq!(wrr.read_u32(), Some(NFS3ERR_ROFS));

        // UMNT succeeds and shutdown closes cleanly
        let mut umnt_args = XdrWriter::new();
        umnt_args.write_string("/");
        assert!(
            client
                .call(MOUNT_PROG, MOUNT_VERS, MOUNTPROC3_UMNT, &umnt_args.finish())
                .is_empty()
        );
        drop(client);
        server.shutdown();
    }

    #[test]
    fn nfs_loopback_readdir_cookie_pagination() {
        let extra: Vec<LazyFsEntry> = (0..10)
            .map(|i| LazyFsEntry {
                handle: 10 + i,
                parent_handle: LAZY_FS_ROOT_HANDLE,
                name: format!("file-{i:02}.txt"),
                size_bytes: 12,
                is_dir: false,
                mtime_unix_s: 1_700_000_000,
            })
            .collect();
        let fs = Arc::new(CountingLazyFs::new(
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicU64::new(0)),
            extra,
        ));
        let server = LoopbackNfsServer::start(fs).expect("start server");
        let mut client = RpcClient::connect(server.addr());

        let mut cookie = 0_u64;
        let mut seen = Vec::new();
        let mut pages = 0usize;
        loop {
            pages += 1;
            let mut rd_args = XdrWriter::new();
            rd_args.write_fh(LAZY_FS_ROOT_HANDLE);
            rd_args.write_u64(cookie);
            rd_args.write_fixed(&COOKIEVERF_ZERO);
            // Tight byte budget forces multiple paginated READDIR calls.
            rd_args.write_u32(220);
            let rd_resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_READDIR, &rd_args.finish());
            let mut rdr = XdrReader::new(&rd_resp);
            assert_eq!(rdr.read_u32(), Some(NFS3_OK));
            let _ = read_post_op_attr(&mut rdr);
            rdr.skip_fixed(8).unwrap();
            while rdr.read_u32() == Some(1) {
                let _fid = rdr.read_u64().unwrap();
                seen.push(rdr.read_string().unwrap().to_string());
                cookie = rdr.read_u64().unwrap();
            }
            if rdr.read_u32() == Some(1) {
                break;
            }
            assert!(pages < 20, "pagination did not terminate");
        }
        assert!(pages > 1, "expected multi-page READDIR response");
        assert_eq!(seen.len(), 13); // ".", "..", "demo.bin", 10 extra files
        assert_eq!(seen[0], ".");
        assert_eq!(seen[1], "..");
        assert_eq!(seen[2], "demo.bin");
        assert_eq!(seen[12], "file-09.txt");
    }

    #[test]
    fn nfs_loopback_rejects_oversized_rpc_record() {
        let fs = Arc::new(CountingLazyFs::new(
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicU64::new(0)),
            Vec::new(),
        ));
        let server = LoopbackNfsServer::start(fs).expect("start server");
        let mut stream = TcpStream::connect(server.addr()).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let bogus_len = (MAX_RPC_MESSAGE_BYTES as u32) + 1;
        let hdr = (RECORD_LAST_FRAG_BIT | bogus_len).to_be_bytes();
        stream.write_all(&hdr).unwrap();
        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "server must close connection on oversized RPC header");
    }

    #[test]
    fn nfs_loopback_readdir_and_readdirplus_enforce_exact_byte_budgets_and_toosmall() {
        let extra: Vec<LazyFsEntry> = (0..5)
            .map(|i| LazyFsEntry {
                handle: 20 + i,
                parent_handle: LAZY_FS_ROOT_HANDLE,
                name: format!("entry-{i:02}.bin"),
                size_bytes: 16,
                is_dir: false,
                mtime_unix_s: 1_700_000_000,
            })
            .collect();
        let fs = Arc::new(CountingLazyFs::new(
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicU64::new(0)),
            extra,
        ));
        let server = LoopbackNfsServer::start(fs).expect("start server");
        let mut client = RpcClient::connect(server.addr());

        // "." entry encoded length = 24 + 1 + 3(pad) = 28 bytes.
        let dot_dir_len = 28usize;
        let dot_plus_len = dot_dir_len + 104;

        // READDIR: count smaller than overhead -> NFS3ERR_TOOSMALL.
        let mut rd = XdrWriter::new();
        rd.write_fh(LAZY_FS_ROOT_HANDLE);
        rd.write_u64(0);
        rd.write_fixed(&COOKIEVERF_ZERO);
        rd.write_u32((READDIR_FIXED_OVERHEAD - 1) as u32);
        let resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_READDIR, &rd.finish());
        assert_eq!(XdrReader::new(&resp).read_u32(), Some(NFS3ERR_TOOSMALL));

        // READDIR: count fits overhead but is 1 byte short of first entry -> NFS3ERR_TOOSMALL.
        let mut rd = XdrWriter::new();
        rd.write_fh(LAZY_FS_ROOT_HANDLE);
        rd.write_u64(0);
        rd.write_fixed(&COOKIEVERF_ZERO);
        rd.write_u32((READDIR_FIXED_OVERHEAD + dot_dir_len - 1) as u32);
        let resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_READDIR, &rd.finish());
        assert_eq!(XdrReader::new(&resp).read_u32(), Some(NFS3ERR_TOOSMALL));

        // READDIR: exact fit for "." returns NFS3_OK with exact length == count.
        let exact_rd_count = (READDIR_FIXED_OVERHEAD + dot_dir_len) as u32;
        let mut rd = XdrWriter::new();
        rd.write_fh(LAZY_FS_ROOT_HANDLE);
        rd.write_u64(0);
        rd.write_fixed(&COOKIEVERF_ZERO);
        rd.write_u32(exact_rd_count);
        let resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_READDIR, &rd.finish());
        assert_eq!(resp.len(), exact_rd_count as usize);
        let mut r = XdrReader::new(&resp);
        assert_eq!(r.read_u32(), Some(NFS3_OK));
        let _ = read_post_op_attr(&mut r);
        r.skip_fixed(8).unwrap();
        assert_eq!(r.read_u32(), Some(1));
        let _ = r.read_u64();
        assert_eq!(r.read_string(), Some("."));
        let _ = r.read_u64();
        assert_eq!(r.read_u32(), Some(0)); // end
        assert_eq!(r.read_u32(), Some(0)); // eof = false

        // READDIR multi-page: every single reply strictly fits within count.
        let mut cookie = 0u64;
        let page_count = 175u32;
        loop {
            let mut rd = XdrWriter::new();
            rd.write_fh(LAZY_FS_ROOT_HANDLE);
            rd.write_u64(cookie);
            rd.write_fixed(&COOKIEVERF_ZERO);
            rd.write_u32(page_count);
            let resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_READDIR, &rd.finish());
            assert!(
                resp.len() <= page_count as usize,
                "READDIR reply {} exceeded count {page_count}",
                resp.len()
            );
            let mut r = XdrReader::new(&resp);
            assert_eq!(r.read_u32(), Some(NFS3_OK));
            let _ = read_post_op_attr(&mut r);
            r.skip_fixed(8).unwrap();
            while r.read_u32() == Some(1) {
                let _ = r.read_u64();
                let _ = r.read_string();
                cookie = r.read_u64().unwrap();
            }
            if r.read_u32() == Some(1) {
                break;
            }
        }

        // READDIRPLUS: maxcount too small for first entry -> NFS3ERR_TOOSMALL.
        let mut rdp = XdrWriter::new();
        rdp.write_fh(LAZY_FS_ROOT_HANDLE);
        rdp.write_u64(0);
        rdp.write_fixed(&COOKIEVERF_ZERO);
        rdp.write_u32(4096);
        rdp.write_u32((READDIR_FIXED_OVERHEAD + dot_plus_len - 1) as u32);
        let resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_READDIRPLUS, &rdp.finish());
        assert_eq!(XdrReader::new(&resp).read_u32(), Some(NFS3ERR_TOOSMALL));

        // READDIRPLUS: dircount too small for first entry -> NFS3ERR_TOOSMALL.
        let mut rdp = XdrWriter::new();
        rdp.write_fh(LAZY_FS_ROOT_HANDLE);
        rdp.write_u64(0);
        rdp.write_fixed(&COOKIEVERF_ZERO);
        rdp.write_u32((dot_dir_len - 1) as u32);
        rdp.write_u32(4096);
        let resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_READDIRPLUS, &rdp.finish());
        assert_eq!(XdrReader::new(&resp).read_u32(), Some(NFS3ERR_TOOSMALL));

        // READDIRPLUS multi-page: every reply strictly obeys both `maxcount` and `dircount`.
        let mut cookie = 0u64;
        let dircount = 64u32;
        let maxcount = 512u32;
        let mut total_names = Vec::new();
        loop {
            let mut rdp = XdrWriter::new();
            rdp.write_fh(LAZY_FS_ROOT_HANDLE);
            rdp.write_u64(cookie);
            rdp.write_fixed(&COOKIEVERF_ZERO);
            rdp.write_u32(dircount);
            rdp.write_u32(maxcount);
            let resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_READDIRPLUS, &rdp.finish());
            assert!(
                resp.len() <= maxcount as usize,
                "READDIRPLUS reply {} exceeded maxcount {maxcount}",
                resp.len()
            );
            let mut r = XdrReader::new(&resp);
            assert_eq!(r.read_u32(), Some(NFS3_OK));
            let _ = read_post_op_attr(&mut r);
            r.skip_fixed(8).unwrap();
            let mut dir_bytes = 0usize;
            while r.read_u32() == Some(1) {
                let _ = r.read_u64();
                let name = r.read_string().unwrap().to_string();
                dir_bytes += 24 + name.len() + xdr_pad_len(name.len());
                total_names.push(name);
                cookie = r.read_u64().unwrap();
                let _ = read_post_op_attr(&mut r).unwrap();
                assert_eq!(r.read_u32(), Some(1));
                let _ = r.read_fh_handle().unwrap();
            }
            assert!(
                dir_bytes <= dircount as usize,
                "READDIRPLUS dir bytes {dir_bytes} exceeded dircount {dircount}"
            );
            if r.read_u32() == Some(1) {
                break;
            }
        }
        assert_eq!(total_names.len(), 8); // ".", "..", "demo.bin", 5 extra entries
    }

    #[test]
    fn nfs_loopback_shutdown_is_bounded_with_stalled_clients() {
        let fs = Arc::new(CountingLazyFs::new(
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicU64::new(0)),
            Vec::new(),
        ));
        let mut server = LoopbackNfsServer::start(fs).expect("start server");

        // Hold one idle socket and one socket stalled mid-RPC-header.
        let idle = TcpStream::connect(server.addr()).expect("connect idle");
        let mut partial = TcpStream::connect(server.addr()).expect("connect partial");
        partial.write_all(&[0x80, 0x00]).expect("write partial hdr");

        let started = Instant::now();
        server.shutdown();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "shutdown blocked too long with stalled clients: {elapsed:?}"
        );

        drop(idle);
        drop(partial);
    }

    #[test]
    fn nfs_loopback_read_skips_stat_rtt_after_lookup() {
        struct StatCountingFs {
            stat_calls: Arc<AtomicUsize>,
            read_calls: Arc<AtomicUsize>,
        }

        impl LazyRemoteFs for StatCountingFs {
            fn stat(&self, handle: u64) -> Result<LazyFsEntry, LazyFsError> {
                self.stat_calls.fetch_add(1, Ordering::AcqRel);
                match handle {
                    LAZY_FS_ROOT_HANDLE => Ok(CountingLazyFs::root()),
                    DEMO_HANDLE => Ok(CountingLazyFs::demo_file()),
                    _ => Err(LazyFsError::NotFound),
                }
            }

            fn lookup(&self, parent_handle: u64, name: &str) -> Result<LazyFsEntry, LazyFsError> {
                if parent_handle == LAZY_FS_ROOT_HANDLE && name == "demo.bin" {
                    Ok(CountingLazyFs::demo_file())
                } else {
                    Err(LazyFsError::NotFound)
                }
            }

            fn readdir(&self, _dir_handle: u64) -> Result<Vec<LazyFsEntry>, LazyFsError> {
                Ok(vec![CountingLazyFs::demo_file()])
            }

            fn read_range(
                &self,
                handle: u64,
                offset: u64,
                len: u32,
            ) -> Result<Vec<u8>, LazyFsError> {
                if handle != DEMO_HANDLE {
                    return Err(LazyFsError::NotFound);
                }
                self.read_calls.fetch_add(1, Ordering::AcqRel);
                Ok(vec![(offset & 0xFF) as u8; len as usize])
            }
        }

        let stat_calls = Arc::new(AtomicUsize::new(0));
        let read_calls = Arc::new(AtomicUsize::new(0));
        let server = LoopbackNfsServer::start(Arc::new(StatCountingFs {
            stat_calls: Arc::clone(&stat_calls),
            read_calls: Arc::clone(&read_calls),
        }))
        .expect("start server");
        let mut client = RpcClient::connect(server.addr());

        let mut lk_args = XdrWriter::new();
        lk_args.write_fh(LAZY_FS_ROOT_HANDLE);
        lk_args.write_string("demo.bin");
        let _ = client.call(NFS_PROG, NFS_VERS, NFSPROC3_LOOKUP, &lk_args.finish());

        let stats_after_lookup = stat_calls.load(Ordering::Acquire);
        for i in 0u64..4 {
            let mut r_args = XdrWriter::new();
            r_args.write_fh(DEMO_HANDLE);
            r_args.write_u64(i * 64);
            r_args.write_u32(64);
            let resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_READ, &r_args.finish());
            assert_eq!(XdrReader::new(&resp).read_u32(), Some(NFS3_OK));
        }

        assert_eq!(read_calls.load(Ordering::Acquire), 4);
        assert_eq!(
            stat_calls.load(Ordering::Acquire),
            stats_after_lookup,
            "READ must reuse cached immutable entry attrs without extra stat RTTs"
        );
    }

    #[test]
    fn nfs_loopback_getattr_detects_revoked_and_evicts_cache() {
        struct RevocableFs {
            revoked: Arc<AtomicBool>,
        }

        impl LazyRemoteFs for RevocableFs {
            fn stat(&self, handle: u64) -> Result<LazyFsEntry, LazyFsError> {
                match handle {
                    LAZY_FS_ROOT_HANDLE => Ok(CountingLazyFs::root()),
                    DEMO_HANDLE if self.revoked.load(Ordering::Acquire) => {
                        Err(LazyFsError::Revoked)
                    }
                    DEMO_HANDLE => Ok(CountingLazyFs::demo_file()),
                    _ => Err(LazyFsError::NotFound),
                }
            }

            fn lookup(&self, parent_handle: u64, name: &str) -> Result<LazyFsEntry, LazyFsError> {
                if parent_handle == LAZY_FS_ROOT_HANDLE && name == "demo.bin" {
                    self.stat(DEMO_HANDLE)
                } else {
                    Err(LazyFsError::NotFound)
                }
            }

            fn readdir(&self, _dir_handle: u64) -> Result<Vec<LazyFsEntry>, LazyFsError> {
                Ok(vec![CountingLazyFs::demo_file()])
            }

            fn read_range(
                &self,
                handle: u64,
                _offset: u64,
                len: u32,
            ) -> Result<Vec<u8>, LazyFsError> {
                if handle == DEMO_HANDLE && !self.revoked.load(Ordering::Acquire) {
                    Ok(vec![0xAB; len as usize])
                } else {
                    Err(LazyFsError::Revoked)
                }
            }
        }

        let revoked = Arc::new(AtomicBool::new(false));
        let server = LoopbackNfsServer::start(Arc::new(RevocableFs {
            revoked: Arc::clone(&revoked),
        }))
        .expect("start server");
        let mut client = RpcClient::connect(server.addr());

        // Populate attr_cache via LOOKUP.
        let mut lk_args = XdrWriter::new();
        lk_args.write_fh(LAZY_FS_ROOT_HANDLE);
        lk_args.write_string("demo.bin");
        let lk_resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_LOOKUP, &lk_args.finish());
        assert_eq!(XdrReader::new(&lk_resp).read_u32(), Some(NFS3_OK));

        // Revoke handle on backend; GETATTR must bypass cache and return NFS3ERR_STALE.
        revoked.store(true, Ordering::Release);
        let mut ga_args = XdrWriter::new();
        ga_args.write_fh(DEMO_HANDLE);
        let ga_resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_GETATTR, &ga_args.finish());
        assert_eq!(XdrReader::new(&ga_resp).read_u32(), Some(NFS3ERR_STALE));

        // Cache entry was evicted, so a subsequent READ also observes NFS3ERR_STALE.
        let mut r_args = XdrWriter::new();
        r_args.write_fh(DEMO_HANDLE);
        r_args.write_u64(0);
        r_args.write_u32(16);
        let r_resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_READ, &r_args.finish());
        assert_eq!(XdrReader::new(&r_resp).read_u32(), Some(NFS3ERR_STALE));
    }

    #[test]
    fn nfs_loopback_read_detects_grown_file_without_premature_eof() {
        struct GrowingFs {
            data: Arc<Mutex<Vec<u8>>>,
        }

        impl LazyRemoteFs for GrowingFs {
            fn stat(&self, handle: u64) -> Result<LazyFsEntry, LazyFsError> {
                match handle {
                    LAZY_FS_ROOT_HANDLE => Ok(CountingLazyFs::root()),
                    DEMO_HANDLE => {
                        let sz = self.data.lock().unwrap().len() as u64;
                        Ok(LazyFsEntry {
                            handle: DEMO_HANDLE,
                            parent_handle: LAZY_FS_ROOT_HANDLE,
                            name: "demo.bin".to_string(),
                            size_bytes: sz,
                            is_dir: false,
                            mtime_unix_s: 1,
                        })
                    }
                    _ => Err(LazyFsError::NotFound),
                }
            }

            fn lookup(&self, parent_handle: u64, name: &str) -> Result<LazyFsEntry, LazyFsError> {
                if parent_handle == LAZY_FS_ROOT_HANDLE && name == "demo.bin" {
                    self.stat(DEMO_HANDLE)
                } else {
                    Err(LazyFsError::NotFound)
                }
            }

            fn readdir(&self, _dir_handle: u64) -> Result<Vec<LazyFsEntry>, LazyFsError> {
                Ok(vec![self.stat(DEMO_HANDLE)?])
            }

            fn read_range(
                &self,
                handle: u64,
                offset: u64,
                len: u32,
            ) -> Result<Vec<u8>, LazyFsError> {
                if handle != DEMO_HANDLE {
                    return Err(LazyFsError::NotFound);
                }
                let data = self.data.lock().unwrap();
                let start = (offset as usize).min(data.len());
                let end = start.saturating_add(len as usize).min(data.len());
                Ok(data[start..end].to_vec())
            }
        }

        let data = Arc::new(Mutex::new(vec![b'a'; 10]));
        let server = LoopbackNfsServer::start(Arc::new(GrowingFs {
            data: Arc::clone(&data),
        }))
        .expect("start server");
        let mut client = RpcClient::connect(server.addr());

        // Cache initial size (10 bytes).
        let mut lk_args = XdrWriter::new();
        lk_args.write_fh(LAZY_FS_ROOT_HANDLE);
        lk_args.write_string("demo.bin");
        let _ = client.call(NFS_PROG, NFS_VERS, NFSPROC3_LOOKUP, &lk_args.finish());

        // Grow file to 20 bytes and read past old EOF.
        data.lock().unwrap().extend_from_slice(&[b'b'; 10]);
        let mut r_args = XdrWriter::new();
        r_args.write_fh(DEMO_HANDLE);
        r_args.write_u64(0);
        r_args.write_u32(20);
        let resp = client.call(NFS_PROG, NFS_VERS, NFSPROC3_READ, &r_args.finish());
        let mut rr = XdrReader::new(&resp);
        assert_eq!(rr.read_u32(), Some(NFS3_OK));
        let attr = read_post_op_attr(&mut rr).unwrap();
        assert_eq!(attr.2, 20);
        assert_eq!(rr.read_u32(), Some(20));
        assert_eq!(rr.read_u32(), Some(1)); // eof at 20
        let payload = rr.read_opaque().unwrap();
        assert_eq!(payload.len(), 20);
        assert!(payload[..10].iter().all(|&b| b == b'a'));
        assert!(payload[10..].iter().all(|&b| b == b'b'));
    }

    #[test]
    fn nfs_loopback_shutdown_detaches_stalled_worker_at_deadline() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let ctx = ServerContext {
            backend: Arc::new({
                struct StallFs {
                    gate: Arc<(Mutex<bool>, Condvar)>,
                    entered: Arc<(Mutex<bool>, Condvar)>,
                }
                impl LazyRemoteFs for StallFs {
                    fn stat(&self, handle: u64) -> Result<LazyFsEntry, LazyFsError> {
                        if handle == DEMO_HANDLE {
                            Ok(CountingLazyFs::demo_file())
                        } else {
                            Err(LazyFsError::NotFound)
                        }
                    }
                    fn lookup(&self, _p: u64, _n: &str) -> Result<LazyFsEntry, LazyFsError> {
                        Err(LazyFsError::NotFound)
                    }
                    fn readdir(&self, _d: u64) -> Result<Vec<LazyFsEntry>, LazyFsError> {
                        Ok(Vec::new())
                    }
                    fn read_range(
                        &self,
                        _h: u64,
                        _o: u64,
                        _l: u32,
                    ) -> Result<Vec<u8>, LazyFsError> {
                        {
                            let (lock, cv) = &*self.entered;
                            *lock.lock().unwrap() = true;
                            cv.notify_all();
                        }
                        let (lock, cv) = &*self.gate;
                        let mut release = lock.lock().unwrap();
                        while !*release {
                            release = cv.wait(release).unwrap();
                        }
                        Ok(Vec::new())
                    }
                }
                StallFs {
                    gate: Arc::clone(&gate),
                    entered: Arc::clone(&entered),
                }
            }),
            attr_cache: Arc::new(Mutex::new(HashMap::new())),
            uid: 0,
            gid: 0,
        };
        let pool = RpcWorkerPool::start(&ctx).expect("start pool");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server_stream, _) = listener.accept().unwrap();
        let mut w = XdrWriter::new();
        w.write_u32(1);
        w.write_u32(RPC_CALL);
        w.write_u32(RPC_VERS);
        w.write_u32(NFS_PROG);
        w.write_u32(NFS_VERS);
        w.write_u32(NFSPROC3_READ);
        w.write_u32(AUTH_NULL);
        w.write_u32(0);
        w.write_u32(AUTH_NULL);
        w.write_u32(0);
        w.write_fh(DEMO_HANDLE);
        w.write_u64(0);
        w.write_u32(16);
        assert!(pool.push(RpcJob {
            msg: w.finish(),
            writer: Arc::new(Mutex::new(server_stream)),
            stop: Arc::new(AtomicBool::new(false)),
        }));
        {
            let (lock, cv) = &*entered;
            let mut started = lock.lock().unwrap();
            let dl = Instant::now() + Duration::from_secs(2);
            while !*started {
                let rem = dl
                    .checked_duration_since(Instant::now())
                    .expect("worker entered");
                started = cv.wait_timeout(started, rem).unwrap().0;
            }
        }
        let started_shutdown = Instant::now();
        pool.shutdown_with_deadline(Instant::now() + Duration::from_millis(120));
        let elapsed = started_shutdown.elapsed();
        assert!(
            elapsed < Duration::from_millis(800),
            "shutdown_with_deadline hung on stalled worker: {elapsed:?}"
        );
        // Release the stalled worker cleanly after verifying bounded shutdown.
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        drop(client);
    }

    #[test]
    fn nfs_loopback_pipelines_concurrent_xids_on_single_connection() {
        struct DeadlineBarrier {
            target: usize,
            state: Mutex<(usize, bool)>,
            cv: Condvar,
            deadline: Instant,
        }

        impl DeadlineBarrier {
            fn new(target: usize, timeout: Duration) -> Self {
                Self {
                    target,
                    state: Mutex::new((0, false)),
                    cv: Condvar::new(),
                    deadline: Instant::now() + timeout,
                }
            }

            fn wait(&self) -> bool {
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.0 += 1;
                if guard.0 >= self.target {
                    guard.1 = true;
                    self.cv.notify_all();
                    return true;
                }
                while !guard.1 {
                    let Some(remaining) = self.deadline.checked_duration_since(Instant::now())
                    else {
                        return false;
                    };
                    let (g, _) = self
                        .cv
                        .wait_timeout(guard, remaining)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard = g;
                }
                true
            }

            fn release(&self) {
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.1 = true;
                self.cv.notify_all();
            }
        }

        struct ReleaseOnDrop(Arc<DeadlineBarrier>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                self.0.release();
            }
        }

        struct BarrierReadFs {
            barrier: Arc<DeadlineBarrier>,
        }

        impl LazyRemoteFs for BarrierReadFs {
            fn stat(&self, handle: u64) -> Result<LazyFsEntry, LazyFsError> {
                match handle {
                    LAZY_FS_ROOT_HANDLE => Ok(CountingLazyFs::root()),
                    DEMO_HANDLE => Ok(CountingLazyFs::demo_file()),
                    _ => Err(LazyFsError::NotFound),
                }
            }

            fn lookup(&self, parent_handle: u64, name: &str) -> Result<LazyFsEntry, LazyFsError> {
                if parent_handle == LAZY_FS_ROOT_HANDLE && name == "demo.bin" {
                    Ok(CountingLazyFs::demo_file())
                } else {
                    Err(LazyFsError::NotFound)
                }
            }

            fn readdir(&self, _dir_handle: u64) -> Result<Vec<LazyFsEntry>, LazyFsError> {
                Ok(vec![CountingLazyFs::demo_file()])
            }

            fn read_range(
                &self,
                _handle: u64,
                offset: u64,
                len: u32,
            ) -> Result<Vec<u8>, LazyFsError> {
                // Only unblocks when all 4 pipelined xids execute concurrently (bounded <= 3 s).
                if !self.barrier.wait() {
                    return Err(LazyFsError::Io("concurrent barrier timed out".into()));
                }
                Ok(vec![(offset & 0xFF) as u8; len as usize])
            }
        }

        let deadline = Instant::now() + Duration::from_secs(3);
        let barrier = Arc::new(DeadlineBarrier::new(4, Duration::from_secs(2)));
        let _release = ReleaseOnDrop(Arc::clone(&barrier));
        let server =
            LoopbackNfsServer::start(Arc::new(BarrierReadFs { barrier })).expect("start server");
        let mut stream = TcpStream::connect(server.addr()).expect("connect");
        stream.set_nodelay(true).unwrap();

        // Warm attr cache with a single lookup first (optional, also tests 1-RTT pipelining).
        for i in 0u32..4 {
            let xid = 101 + i;
            let mut w = XdrWriter::new();
            w.write_u32(xid);
            w.write_u32(RPC_CALL);
            w.write_u32(RPC_VERS);
            w.write_u32(NFS_PROG);
            w.write_u32(NFS_VERS);
            w.write_u32(NFSPROC3_READ);
            w.write_u32(AUTH_NULL);
            w.write_u32(0);
            w.write_u32(AUTH_NULL);
            w.write_u32(0);
            w.write_fh(DEMO_HANDLE);
            w.write_u64(u64::from(i));
            w.write_u32(16);
            write_rpc_record(&mut stream, &w.finish()).expect("send pipelined READ");
        }

        let mut seen = std::collections::HashSet::new();
        for _ in 0..4 {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .expect("pipelined reads timed out");
            stream.set_read_timeout(Some(remaining)).unwrap();
            let mut resp = Vec::new();
            loop {
                let mut hdr = [0u8; 4];
                stream
                    .read_exact(&mut hdr)
                    .expect("read pipelined record header before deadline");
                let raw = u32::from_be_bytes(hdr);
                let last = (raw & 0x8000_0000) != 0;
                let frag_len = (raw & 0x7fff_ffff) as usize;
                let start = resp.len();
                resp.resize(start + frag_len, 0);
                stream
                    .read_exact(&mut resp[start..])
                    .expect("read pipelined record body before deadline");
                if last {
                    break;
                }
            }
            let mut r = XdrReader::new(&resp);
            let xid = r.read_u32().unwrap();
            assert_eq!(r.read_u32(), Some(RPC_REPLY));
            assert_eq!(r.read_u32(), Some(MSG_ACCEPTED));
            let _ = r.read_u32().unwrap();
            let _ = r.read_opaque().unwrap();
            assert_eq!(r.read_u32(), Some(ACCEPT_SUCCESS));
            assert_eq!(r.read_u32(), Some(NFS3_OK));
            let _ = read_post_op_attr(&mut r);
            assert_eq!(r.read_u32(), Some(16));
            let _ = r.read_u32(); // eof
            let data = r.read_opaque().unwrap();
            let expected_byte = (xid - 101) as u8;
            assert!(data.iter().all(|&b| b == expected_byte));
            seen.insert(xid);
        }
        assert_eq!(seen.len(), 4);
    }
}
