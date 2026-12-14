//! Optional stereo playback for an explicitly opted-in Mac viewer.
//! No microphone, loopback capture or system volume changes.
use crate::audio::{AudioPlayback, AudioSink};
use plugged_in_media::{
    audio::{MAX_DATAGRAM, Playout, Track},
    mac_audio::Output,
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread;
use std::time::{Duration, Instant};

const BATCH: usize = 16;

/// Check the codec on a worker. Open hardware only on a due block. This lets the
/// caller continue with a silent viewer if the codec is missing.
pub fn playback(track: Track) -> Result<AudioPlayback, String> {
    let (tx, rx) = mpsc::sync_channel(BATCH);
    let (ready, wait) = mpsc::channel();
    let paused = Arc::new(AtomicBool::new(false));
    let gate = paused.clone();
    let shutdown = Arc::new(AtomicBool::new(false));
    let exiting = shutdown.clone();
    let worker = thread::Builder::new()
        .name("screen-audio".into())
        .spawn(move || {
            let output = match Output::open(track.codec) {
                Ok(output) => output,
                Err(error) => {
                    let _ = ready.send(Err(error));
                    return;
                }
            };
            if ready.send(Ok(())).is_ok()
                && let Err(error) = run(track, rx, &gate, &exiting, output)
            {
                eprintln!("screen audio stopped: {error}");
            }
        })
        .map_err(|e| e.to_string())?;
    wait.recv_timeout(Duration::from_secs(3))
        .map_err(|e| e.to_string())??;
    Ok(AudioPlayback::new(
        track,
        Arc::new(Sink {
            tx,
            paused,
            shutdown,
            worker: Mutex::new(Some(worker)),
        }),
    ))
}

enum Message {
    Packet(Instant, Vec<u8>),
    Flush(mpsc::Sender<()>),
    Stop,
}

struct Sink {
    tx: mpsc::SyncSender<Message>,
    paused: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    worker: Mutex<Option<thread::JoinHandle<()>>>,
}

impl AudioSink for Sink {
    fn failed(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
            || self
                .worker
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(thread::JoinHandle::is_finished)
    }

    fn packet(&self, bytes: &[u8]) {
        if bytes.len() <= MAX_DATAGRAM && !self.paused.load(Ordering::Acquire) {
            let _ = self
                .tx
                .try_send(Message::Packet(Instant::now(), bytes.to_vec()));
        }
    }

    fn mute(&self, muted: bool) {
        let guard = self.worker.lock().unwrap();
        if guard.is_none() {
            return;
        }
        if muted {
            self.paused.store(true, Ordering::Release);
            let (ack, done) = mpsc::channel();
            if self.tx.try_send(Message::Flush(ack)).is_err()
                || done.recv_timeout(Duration::from_millis(100)).is_err()
            {
                // Refuse to resume after a failed flush. A stalled output
                // device must not wedge the video and input tasks.
                self.shutdown.store(true, Ordering::Release);
                let _ = self.tx.try_send(Message::Stop);
            }
        } else if !self.shutdown.load(Ordering::Acquire) {
            self.paused.store(false, Ordering::Release);
        }
    }

    fn stop(&self) {
        if let Some(worker) = self.worker.lock().unwrap().take() {
            self.paused.store(true, Ordering::Release);
            self.shutdown.store(true, Ordering::Release);
            let _ = self.tx.try_send(Message::Stop);
            if worker.is_finished() {
                let _ = worker.join();
            }
        }
    }
}

fn run(
    track: Track,
    rx: mpsc::Receiver<Message>,
    paused: &AtomicBool,
    shutdown: &AtomicBool,
    mut output: Output,
) -> Result<(), String> {
    let start = Instant::now();
    let now = || start.elapsed().as_micros() as u64;
    let new_queue = || Playout::new(track, 3).expect("15 ms fits the playout queue");
    let mut queue = new_queue();
    let idle = Duration::from_secs(60);
    let mut wait = idle;
    loop {
        if shutdown.load(Ordering::Acquire) {
            return Ok(());
        }
        // Drain one bounded channel batch before deciding a packet was
        // lost. AudioUnit consumes the reserve on its own hardware clock.
        let first = match rx.recv_timeout(wait) {
            Ok(msg) => Some(msg),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
            Err(mpsc::RecvTimeoutError::Timeout) => None,
        };
        let timed_out = first.is_none();
        for message in first.into_iter().chain(rx.try_iter()).take(BATCH) {
            match message {
                Message::Packet(at, packet) if !paused.load(Ordering::Acquire) => {
                    if at.elapsed() < Duration::from_millis(35) {
                        queue.push(now(), &packet);
                    }
                }
                Message::Flush(ack) => {
                    queue = new_queue();
                    output.clear()?;
                    let _ = ack.send(());
                }
                Message::Stop => return Ok(()),
                Message::Packet(..) => (),
            }
        }
        wait = idle;
        for _ in 0..8 {
            if paused.load(Ordering::Acquire) || shutdown.load(Ordering::Acquire) {
                break;
            }
            let Some(buffered) = output.writable_reserve()? else {
                break;
            };
            let tick = queue.pull_for_device(buffered);
            if matches!(tick, plugged_in_media::audio::Tick::Wait) {
                break;
            }
            output.play(tick)?;
        }
        if !paused.load(Ordering::Acquire) && !shutdown.load(Ordering::Acquire) {
            if queue.has_pending() {
                wait = Duration::from_micros(plugged_in_media::audio::PERIOD_US);
            } else {
                if timed_out {
                    output.conceal_if_due()?;
                }
                wait = output.concealment_wait().unwrap_or(idle);
            }
        }
    }
}
