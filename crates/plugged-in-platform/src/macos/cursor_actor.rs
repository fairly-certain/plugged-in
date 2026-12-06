//! Single-owner serialized macOS Quartz cursor actor (`CursorActor` + `CursorBackend`).
//!
//! Guarantees:
//! 1. All WindowServer cursor calls (`hide`, `show`, `associate`, `warp`) execute on ONE
//!    dedicated interactive thread—never racing between `CGEventTap` and Tokio tasks.
//! 2. Departure hides and dissociates **at the seam** (zero corner-park warp, zero `+1720px` spike).
//! 3. Return executes in strict order: `warp(landing)` while still hidden & dissociated ->
//!    `associate(1)` -> balanced `show` -> `on_done()` flips focus to Local.
//! 4. Hide/show counts are strictly 1:1 balanced across normal return, escape, disconnect, and Drop.

use std::sync::mpsc::{self, Sender};
use std::thread::{self, JoinHandle};

use crate::macos::ffi::*;
use crate::now_monotonic_us;

/// Abstract Quartz cursor operations so exact call order and hide/show balance can be
/// unit-tested deterministically on a mock backend without touching the real display.
pub trait CursorBackend: Send + 'static {
    fn init(&mut self) {}
    fn hide_cursor(&mut self) -> CGError;
    fn show_cursor(&mut self) -> CGError;
    fn is_cursor_visible(&self) -> bool {
        false
    }
    fn associate(&mut self, connected: bool) -> CGError;
    fn warp(&mut self, x: f64, y: f64) -> CGError;
}

/// Real Apple Quartz cursor backend enabling `SetsCursorInBackground` for background daemons,
/// checking `CGError` codes, and using 32-bit `boolean_t` (`u32`).
pub struct QuartzCursorBackend;

impl CursorBackend for QuartzCursorBackend {
    fn init(&mut self) {
        let _ = enable_background_cursor_control();
    }

    fn hide_cursor(&mut self) -> CGError {
        // SAFETY: CoreGraphics display cursor hide taking a POD display ID.
        unsafe { CGDisplayHideCursor(CGMainDisplayID()) }
    }

    fn show_cursor(&mut self) -> CGError {
        // SAFETY: CoreGraphics display cursor show taking a POD display ID.
        unsafe { CGDisplayShowCursor(CGMainDisplayID()) }
    }

    fn is_cursor_visible(&self) -> bool {
        is_cursor_visible()
    }

    fn associate(&mut self, connected: bool) -> CGError {
        // SAFETY: Apple `boolean_t` is a 32-bit unsigned integer (`1` = true, `0` = false).
        unsafe { CGAssociateMouseAndMouseCursorPosition(u32::from(connected)) }
    }

    fn warp(&mut self, x: f64, y: f64) -> CGError {
        // SAFETY: `CGWarpMouseCursorPosition` takes a POD `CGPoint`.
        unsafe { CGWarpMouseCursorPosition(CGPoint { x, y }) }
    }
}

/// Result reported back to the caller after a serialized return transaction completes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CursorReturnResult {
    pub warp_err: CGError,
    pub associate_err: CGError,
    pub show_err: CGError,
    /// Measured execution time of `warp -> associate(1) -> show` in microseconds.
    pub actor_us: u64,
}

enum CursorOp {
    EnterRemoteAtAnchor(Option<(f64, f64)>),
    PinHiddenAnchor(f64, f64),
    ReturnToLocal {
        warp_to: Option<(f64, f64)>,
        on_done: Box<dyn FnOnce(CursorReturnResult) + Send>,
    },
    Shutdown,
}

/// Handle to the single-owner serialized cursor actor thread.
pub struct CursorActor {
    tx: Sender<CursorOp>,
    handle: Option<JoinHandle<()>>,
}

impl CursorActor {
    pub fn spawn_quartz() -> Self {
        Self::spawn_with_backend(QuartzCursorBackend)
    }

    pub fn spawn_with_backend<B: CursorBackend>(mut backend: B) -> Self {
        let (tx, rx) = mpsc::channel::<CursorOp>();
        let handle = thread::Builder::new()
            .name("plugged-in-macos-cursor".into())
            .spawn(move || {
                // SAFETY: Pure pthread QoS hint elevating the cursor actor to interactive priority.
                unsafe {
                    let _ = pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
                }
                backend.init();
                let mut hide_depth = 0u32;
                let mut dissociated = false;

                while let Ok(op) = rx.recv() {
                    match op {
                        CursorOp::EnterRemoteAtAnchor(anchor) => {
                            // Hide first (now effective in background via SetsCursorInBackground),
                            // then dissociate, then optionally pin to the safe seam anchor.
                            if hide_depth == 0 && backend.hide_cursor() == 0 {
                                hide_depth = 1;
                            }
                            if !dissociated && backend.associate(false) == 0 {
                                dissociated = true;
                            }
                            if let Some((ax, ay)) = anchor {
                                let _ = backend.warp(ax, ay);
                            }
                        }
                        CursorOp::PinHiddenAnchor(ax, ay) => {
                            // Only pin while remote (hidden): prevents background macOS cursor
                            // drift into Dock/Menu Bar/Hot Corners when WindowServer ignores
                            // `associate(false)` for non-foreground processes.
                            if hide_depth > 0 {
                                if backend.is_cursor_visible() && backend.hide_cursor() == 0 {
                                    hide_depth = hide_depth.saturating_add(1);
                                }
                                let _ = backend.warp(ax, ay);
                            }
                        }
                        CursorOp::ReturnToLocal { warp_to, on_done } => {
                            let t0 = now_monotonic_us();
                            // Strict Quartz order:
                            // 1) Warp while STILL hidden & dissociated (zero corner flash / race)
                            let warp_err = match warp_to {
                                Some((x, y)) => backend.warp(x, y),
                                None => 0,
                            };
                            // 2) Re-associate physical HID motion with the cursor
                            let associate_err = if dissociated {
                                let err = backend.associate(true);
                                if err == 0 {
                                    dissociated = false;
                                }
                                err
                            } else {
                                0
                            };
                            // 3) Balanced show_cursor (exact 1:1 with hide_depth)
                            let mut show_err = 0;
                            while hide_depth > 0 {
                                let err = backend.show_cursor();
                                if err != 0 && show_err == 0 {
                                    show_err = err;
                                }
                                hide_depth -= 1;
                            }
                            let actor_us = now_monotonic_us().saturating_sub(t0);
                            // 4) Notify caller to publish Local ownership AFTER Quartz settles
                            on_done(CursorReturnResult {
                                warp_err,
                                associate_err,
                                show_err,
                                actor_us,
                            });
                        }
                        CursorOp::Shutdown => {
                            if dissociated {
                                let _ = backend.associate(true);
                            }
                            while hide_depth > 0 {
                                let _ = backend.show_cursor();
                                hide_depth -= 1;
                            }
                            break;
                        }
                    }
                }
            })
            .expect("spawn macOS cursor actor thread");

        Self {
            tx,
            handle: Some(handle),
        }
    }

    /// Hide and dissociate the cursor right at a safe seam anchor (non-blocking).
    pub fn enter_remote_at_anchor(&self, anchor: Option<(f64, f64)>) {
        let _ = self.tx.send(CursorOp::EnterRemoteAtAnchor(anchor));
    }

    /// Re-pin the still-hidden cursor to `(ax, ay)` if macOS background association drifted.
    pub fn pin_hidden_anchor(&self, ax: f64, ay: f64) {
        let _ = self.tx.send(CursorOp::PinHiddenAnchor(ax, ay));
    }

    /// Return cursor to local ownership in strict order (`warp -> associate(1) -> show -> on_done`).
    pub fn return_to_local(
        &self,
        warp_to: Option<(f64, f64)>,
        on_done: impl FnOnce(CursorReturnResult) + Send + 'static,
    ) {
        let _ = self.tx.send(CursorOp::ReturnToLocal {
            warp_to,
            on_done: Box::new(on_done),
        });
    }
}

impl Drop for CursorActor {
    fn drop(&mut self) {
        let _ = self.tx.send(CursorOp::Shutdown);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Debug, PartialEq)]
    enum Call {
        Hide,
        Show,
        Associate(bool),
        Warp(i32, i32),
        Done,
    }

    struct MockBackend {
        log: Arc<Mutex<Vec<Call>>>,
    }

    impl CursorBackend for MockBackend {
        fn hide_cursor(&mut self) -> CGError {
            self.log.lock().unwrap().push(Call::Hide);
            0
        }
        fn show_cursor(&mut self) -> CGError {
            self.log.lock().unwrap().push(Call::Show);
            0
        }
        fn associate(&mut self, connected: bool) -> CGError {
            self.log.lock().unwrap().push(Call::Associate(connected));
            0
        }
        fn warp(&mut self, x: f64, y: f64) -> CGError {
            self.log
                .lock()
                .unwrap()
                .push(Call::Warp(x.round() as i32, y.round() as i32));
            0
        }
    }

    #[test]
    fn cursor_actor_enforces_warp_before_associate_before_show_and_no_corner_park() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let actor = CursorActor::spawn_with_backend(MockBackend { log: log.clone() });

        // Double enter must NOT double-hide and pins safely near seam anchor.
        actor.enter_remote_at_anchor(Some((12.0, 540.0)));
        actor.enter_remote_at_anchor(Some((12.0, 540.0)));
        actor.pin_hidden_anchor(12.0, 540.0);

        let (tx, rx) = mpsc::channel();
        let log_done = log.clone();
        actor.return_to_local(Some((14.0, 540.0)), move |res| {
            assert_eq!(res.warp_err, 0);
            assert_eq!(res.associate_err, 0);
            assert_eq!(res.show_err, 0);
            log_done.lock().unwrap().push(Call::Done);
            let _ = tx.send(());
        });
        // Pin arriving AFTER ReturnToLocal MUST be a no-op!
        actor.pin_hidden_anchor(12.0, 540.0);
        rx.recv().unwrap();
        drop(actor);

        let recorded = log.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![
                Call::Hide,
                Call::Associate(false),
                Call::Warp(12, 540),
                Call::Warp(12, 540),
                Call::Warp(12, 540),
                Call::Warp(14, 540),
                Call::Associate(true),
                Call::Show,
                Call::Done,
            ]
        );
    }
}
