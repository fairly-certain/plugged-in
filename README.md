# plugged-in

An embeddable, ultra-low-latency, clean-room personal device fabric in Rust (`Apache-2.0 OR MIT`) for seamless input sharing, clipboard sync, zero-copy screen/window streaming, and first-class phone control across macOS, Linux (Wayland-first), iOS, and Android.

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

## Sibling Repositories

- [`../plugged-in-desktop`](../plugged-in-desktop) — Standalone native desktop app (Rune) and mobile companion apps
- [`../plugged-in-internal`](../plugged-in-internal) — Vision, architecture specs, ADRs, research briefs, roadmap, and hill-climbing benchmark logs
