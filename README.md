# plugged-in

> [!NOTE]
> **Very early alpha software.** `plugged-in` is in active development and is heavily tailored to the author's own setup and workflows while being made more general. Expect rough edges, breaking changes, and parts that assume a specific environment. Feedback, questions, and issues are very welcome.

An embeddable, ultra-low-latency, clean-room personal device fabric in Rust (`Apache-2.0`) for seamless input sharing, clipboard sync, zero-copy screen/window streaming, and first-class phone control across macOS, Linux (Wayland-first), iOS, and Android.

Designed on the **`libghostty` model**: the core library owns zero UI and zero windowing, exposing a safe Rust API (for direct Cargo embedding into apps like `somewhere-desktop` and `plugged-in-desktop`), a C11 ABI (`plugged-in-ffi`), and Swift/Kotlin bindings (`plugged-in-uniffi`).

## Set up remote display sharing on Linux

Run `bash scripts/install-agent-linux.sh --arm-display` in your Wayland session.
Choose the display and allow sharing when prompted. The agent opens the display
twice to check that the desktop portal can restore your permission. This step
requests only the physical display. Keyboard control and virtual displays have
separate permissions.

To check an existing installation, close any active sharing session and run
`~/.local/bin/plugged-in-agent --arm-display` from the same Linux account.
Over SSH, use the signed-in desktop session's user bus. A valid saved grant
can be reused remotely. If the desktop asks for fresh consent, approve it
from the graphical session before relying on unattended access.

From a Mac, close the viewer and run `scripts/check-linux-display.sh ssh-host`
to check a saved grant over SSH. Use the SSH alias of the signed-in desktop user.

## Workspace Layout

| Crate | Role |
| :--- | :--- |
| `plugged-in-protocol` | `no_std`-friendly, `#![forbid(unsafe_code)]`, zero-alloc wire types, USB HID scancodes, 256-bit `PressedKeys` invariant, scroll/touch/media framing |
| `plugged-in-transport` | QUIC (`quinn`) with BBR + RFC 9221 datagrams + 0-RTT resume, Tailscale LocalAPI discovery & trust, LAN fast-path upgrade, `InMemoryTransport` sim |
| `plugged-in-platform` | OS input capture/inject & sleep/wake hooks (`unsafe` isolated here): macOS (`CGEventTap`, `objc2`) and Linux Wayland (`ashpd` + `reis` `libei`, wlroots protocols) |
| `plugged-in-media` | Zero-copy hardware capture/encode/decode: macOS (`ScreenCaptureKit`, `VideoToolbox`, `CGVirtualDisplay` → `IOSurface`) and Linux (`PipeWire`, VA-API/NVENC/Vulkan Video → `DMA-BUF`) |
| `plugged-in-core` | The embeddable `Engine` boundary: dedicated RT input threads, wait-free `rtrb` SPSC rings, non-blocking `EngineHost` callbacks, `fake-engine` feature for headless UI tests |
| `plugged-in-wgpu` | Opt-in thin adapter (`VideoFrame` → `wgpu::Texture`) kept outside `plugged-in-core` so host apps with pinned `wgpu-hal` (like Rune) never hit version conflicts |
| `plugged-in-ffi` | C11 ABI (`cdylib` + `staticlib` + `cbindgen` header) + zero-copy data-plane callback escape hatch |
| `plugged-in-uniffi` | Idiomatic Swift (`async/await`) and Kotlin (`coroutines`/`Flow`) control-plane bindings for iOS & Android |
| `plugged-in-bench` | Two-tier hill-climbing harness: deterministic synthetic loopback/fault-injection sim + real Mac↔Linux hardware latency/wake/video/power runner |

## Separate the pointer from Linux screen video

Build the Linux host with `pkg-config` and the PipeWire development headers
(`libpipewire-0.3-dev` on Debian/Ubuntu, `pipewire-devel` on Fedora/openSUSE,
or `pipewire` on Arch). `scripts/install-agent-linux.sh` checks for and installs
these automatically (pass `--no-deps` to skip). Without the SDK, the default
host requests a cursor embedded in the video. A viewer needs no new protocol
support.

Monitor and virtual captures request cursor metadata when supported. A second
PipeWire connection reads only metadata from the same authorised portal source.
The host waits for a valid cursor update before announcing a separate pointer.
It sends position and visibility through PICR. Viewers draw their standard
pointer with its own hotspot. Custom bitmap artwork is not transmitted.

If the reader cannot start, the host retries once with an embedded cursor when
it can restore the same source mode. Missing consent or a failed reader during
a live stream ends capture. Reconnect or select `CursorOwner::EmbeddedInVideo`
to keep the compositor's exact pointer artwork. An explicit supported sampler
uses hidden capture where available.

On an already approved Linux monitor with VA-API HEVC, run these checks from
the active desktop session. The first checks cold and prewarmed capture, an
encoded keyframe and the outgoing cursor packet. The second disables PipeWire
modules in the test process to exercise embedded recovery.

```sh
PLUGGED_IN_UNATTENDED=1 cargo test -p plugged-in-session --lib monitor_cursor_alongside_video -- --ignored --nocapture
PLUGGED_IN_UNATTENDED=1 PIPEWIRE_MODULE_DIR=/nonexistent cargo test -p plugged-in-platform --lib unavailable_observer_restores_embedded_monitor -- --ignored
```

With `GST_DEBUG=GST_CAPS:5`, compare the current caps on `pwsrc:src` for all
three starts. On a DMA-BUF host, check that each still uses `memory:DMABuf`.

## Verify hover from decoded pixels on Linux

Use a release build with the default GPU features and a working hardware video
decoder. The synthetic host records absolute pointer input in memory. It draws
the highlighted zone from the received position. No OS input or screen capture
is needed.

```sh
set -e
for direction in viewer-dials-host host-dials-viewer; do
    target/release/plugged-in-bench session-e2e --role loopback --pinned \
        --direction "$direction" --source synthetic --workload hover_to_highlight \
        --pixel-hover --duration-s 5 --hover-interval-ms 250 \
        --readback-mode periodic_golden --scorecard-out "hover-$direction.json"
done
```

In each scorecard, require `pixel_hover_required`, a passing `hover_oracle`,
equal nonzero `matched_with_zone` and `stimuli_sent`, zero misses and wrong
matches, and a passing `static_visual.passes_lan_gate`. The viewer reads the
stimulus ID and checks the highlighted region on every decoded frame. The
readback mode controls the separate full-image quality checks. Pixel inspection
adds work on the decode path. These timings describe a headless test and
cannot establish physical display latency.

## Sibling Repositories

- [`../plugged-in-desktop`](../plugged-in-desktop) — Standalone native desktop app (Rune) and mobile companion apps
- [Plugged-In in the private suite repository](https://github.com/fairly-certain/fairly-certain-internal/tree/main/products/plugged-in) — Vision, architecture specs, ADRs, research briefs, roadmap, and hill-climbing benchmark logs
