//! A local one-shot permission window owns the host end of a single share.
//! No network message can open the window, select an output or renew consent.
use plugged_in_session::{
    HostSourceMode, PinnedHostConfig, PrestartedMonitorCapture,
    audio::{AudioGrant, AudioSource, desktop_track},
    linux_audio, run_desktop_host,
};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

async fn connect() -> Option<UnixStream> {
    let dir = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?);
    let meta = dir.symlink_metadata().ok()?;
    let uid = std::fs::metadata("/proc/self").ok()?.uid();
    if !dir.is_absolute() || !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return None;
    }
    let path = dir.join("plugged-in-sound.sock");
    let file = path.symlink_metadata().ok()?;
    if !file.file_type().is_socket() || file.uid() != uid {
        return None;
    }
    let socket = UnixStream::connect(path).await.ok()?;
    (socket.peer_cred().ok()?.uid() == uid).then_some(socket)
}

async fn selected_output(socket: &mut UnixStream) -> Option<String> {
    let mut name = String::new();
    let mut reader = BufReader::new(socket.take(264));
    reader.read_line(&mut name).await.ok()?;
    let sink = name.strip_prefix("SOUND1 ")?.strip_suffix('\n')?;
    (!sink.is_empty() && sink.len() <= 255).then(|| sink.to_owned())
}

async fn hold(mut socket: UnixStream, source: AudioSource, binding: &str) {
    let Ok(Some(sink)) =
        tokio::time::timeout(Duration::from_secs(1), selected_output(&mut socket)).await
    else {
        return;
    };
    let mut byte = [0];
    // EOF and unexpected input both withdraw permission. Never retain the
    // grant across a reconnect, a new screen share or a closed window.
    while !source.requested() {
        tokio::select! {
            biased;
            _ = socket.read(&mut byte) => return,
            () = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
    }
    if socket.write_all(b"1").await.is_err() {
        return;
    }
    let Ok(capture) = linux_audio::start(source, desktop_track(binding), sink) else {
        return;
    };
    loop {
        tokio::select! {
            _ = socket.read(&mut byte) => break,
            () = tokio::time::sleep(Duration::from_millis(100)) => {
                if capture.is_finished() { break; }
            }
        }
    }
}

pub(super) async fn run(
    cfg: PinnedHostConfig,
    prestarted: Option<PrestartedMonitorCapture>,
    binding: &str,
) -> Result<(), String> {
    if cfg.source != HostSourceMode::Display || cfg.media_session.as_quinn().is_none() {
        return run_desktop_host(cfg, prestarted, None).await;
    }
    let Ok(Some(socket)) = tokio::time::timeout(Duration::from_millis(100), connect()).await else {
        return run_desktop_host(cfg, prestarted, None).await;
    };
    let (source, grant): (_, AudioGrant) = AudioSource::grant(desktop_track(binding));
    let video = run_desktop_host(cfg, prestarted, Some(grant));
    tokio::pin!(video);
    tokio::select! {
        result = &mut video => result,
        () = hold(socket, source, binding) => video.await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn one_shot_local_grant_requires_a_complete_output_name() {
        for (msg, expected) in [
            ("SOUND1 test-speaker\n", Some("test-speaker")),
            ("SOUND1 \n", None),
            ("SOUND1 speaker", None),
            ("speaker\n", None),
        ] {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            client.write_all(msg.as_bytes()).await.unwrap();
            drop(client);
            assert_eq!(selected_output(&mut server).await.as_deref(), expected);
        }
    }
}
