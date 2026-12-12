//! Per-source unattended readiness probe (`display` / `virtual`) and physical-wake policy.
//!
//! - macOS: physical display wake (`CGDisplayIsAsleep`), lock / console state
//!   (`CGSessionCopyCurrentDictionary`), headless / lid-closed (no online displays), and Screen
//!   Recording consent. `CGVirtualDisplay` stays `ready` while the physical panel sleeps.
//! - Linux: persisted `xdg-desktop-portal` restore tokens per mode (`token_persisted`) and the
//!   presence of a graphical session (`WAYLAND_DISPLAY` / `DISPLAY`).

use plugged_in_protocol::{SeatSourceStatus, SourceMode, SourceReadiness};

use crate::power::PhysicalWakePolicy;

/// Environment variable selecting the physical wake policy (`opt_in` | `never`).
pub const PHYSICAL_WAKE_ENV: &str = "PLUGGED_IN_PHYSICAL_WAKE";

impl PhysicalWakePolicy {
    /// Parse `PLUGGED_IN_PHYSICAL_WAKE` (`opt_in` | `never`; default `never`).
    #[must_use]
    pub fn from_env_value(raw: Option<&str>) -> Self {
        let allow = raw.is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "opt_in" | "opt-in" | "optin" | "1" | "true"
            )
        });
        Self {
            allow_physical_wake: allow,
        }
    }

    /// Read [`PHYSICAL_WAKE_ENV`] from the process environment.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_env_value(std::env::var(PHYSICAL_WAKE_ENV).ok().as_deref())
    }

    /// Effective policy for a resolved source: wake is only ever considered when the
    /// physical `display` was explicitly requested (never for `virtual` / `auto -> virtual`).
    #[must_use]
    pub fn for_source(self, resolved: SourceMode, explicitly_requested: bool) -> Self {
        Self {
            allow_physical_wake: self.allow_physical_wake
                && resolved == SourceMode::Display
                && explicitly_requested,
        }
    }
}

/// Raw platform facts behind [`probe_source_statuses`] (pure mapping is unit-tested).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SourceProbeFacts {
    pub gui_session: bool,
    pub screen_locked: bool,
    pub display_asleep: bool,
    pub headless: bool,
    pub capture_consent: bool,
    pub virtual_supported: bool,
    pub display_token_persisted: bool,
    pub virtual_token_persisted: bool,
    /// Linux portal model: readiness requires a persisted restore token.
    pub token_gated: bool,
}

/// Map probe facts to `[display, virtual]` statuses.
#[must_use]
pub fn statuses_from_facts(f: SourceProbeFacts) -> Vec<SeatSourceStatus> {
    let display = if !f.gui_session {
        SourceReadiness::NoGuiSession
    } else if f.token_gated {
        if f.display_token_persisted {
            SourceReadiness::Ready
        } else {
            SourceReadiness::NeedsConsent
        }
    } else if !f.capture_consent {
        SourceReadiness::NeedsConsent
    } else if f.screen_locked {
        SourceReadiness::Locked
    } else if f.display_asleep || f.headless {
        SourceReadiness::DisplayAsleep
    } else {
        SourceReadiness::Ready
    };
    let virt = if !f.virtual_supported {
        SourceReadiness::Unsupported
    } else if !f.gui_session {
        SourceReadiness::NoGuiSession
    } else if f.token_gated {
        if f.virtual_token_persisted {
            SourceReadiness::Ready
        } else {
            SourceReadiness::NeedsConsent
        }
    } else if !f.capture_consent {
        SourceReadiness::NeedsConsent
    } else {
        // A virtual display renders even while the physical panel sleeps or is locked.
        SourceReadiness::Ready
    };
    vec![
        SeatSourceStatus {
            mode: SourceMode::Display,
            readiness: display,
            token_persisted: f.display_token_persisted,
        },
        SeatSourceStatus {
            mode: SourceMode::Virtual,
            readiness: virt,
            token_persisted: f.virtual_token_persisted,
        },
    ]
}

#[cfg(target_os = "macos")]
fn probe_facts() -> SourceProbeFacts {
    use crate::macos::ffi::{
        CFDictionaryGetValue, CFRelease, CFStringCreateWithCString, CGDisplayIsAsleep,
        CGGetOnlineDisplayList, CGMainDisplayID, CGPreflightScreenCaptureAccess,
        CGSessionCopyCurrentDictionary, kCFBooleanTrue, kCFStringEncodingUTF8,
    };

    // SAFETY: `CGPreflightScreenCaptureAccess` takes no arguments and only reads TCC state.
    let capture_consent = unsafe { CGPreflightScreenCaptureAccess() };
    let mut count: u32 = 0;
    // SAFETY: a null list with `max = 0` asks CoreGraphics for the count only.
    let rc = unsafe { CGGetOnlineDisplayList(0, std::ptr::null_mut(), &raw mut count) };
    let headless = rc != 0 || count == 0;
    // SAFETY: plain value-type CoreGraphics queries.
    let display_asleep = unsafe { CGDisplayIsAsleep(CGMainDisplayID()) } != 0;

    // SAFETY: returns a +1 dictionary (or null) that we release below.
    let dict = unsafe { CGSessionCopyCurrentDictionary() };
    let (gui_session, screen_locked) = if dict.is_null() {
        (false, false)
    } else {
        let bool_key = |name: &std::ffi::CStr| -> Option<bool> {
            // SAFETY: `name` is a valid NUL-terminated C string; the created CFString is
            // released before returning, and `CFDictionaryGetValue` borrows (get rule).
            unsafe {
                let key = CFStringCreateWithCString(
                    std::ptr::null(),
                    name.as_ptr(),
                    kCFStringEncodingUTF8,
                );
                if key.is_null() {
                    return None;
                }
                let v = CFDictionaryGetValue(dict, key);
                CFRelease(key);
                if v.is_null() {
                    None
                } else {
                    Some(v == kCFBooleanTrue)
                }
            }
        };
        let on_console = bool_key(c"kCGSSessionOnConsoleKey").unwrap_or(true);
        let locked = bool_key(c"CGSSessionScreenIsLocked").unwrap_or(false);
        // SAFETY: balances the +1 from `CGSessionCopyCurrentDictionary`.
        unsafe { CFRelease(dict) };
        (on_console, locked)
    };
    SourceProbeFacts {
        gui_session,
        screen_locked,
        display_asleep,
        headless,
        capture_consent,
        virtual_supported: true,
        display_token_persisted: false,
        virtual_token_persisted: false,
        token_gated: false,
    }
}

#[cfg(target_os = "linux")]
fn probe_facts() -> SourceProbeFacts {
    use crate::linux::{ScreenCastMode, has_persisted_screencast_token_for};
    let gui_session = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
    SourceProbeFacts {
        gui_session,
        screen_locked: false,
        display_asleep: false,
        headless: false,
        capture_consent: true,
        virtual_supported: true,
        display_token_persisted: has_persisted_screencast_token_for(ScreenCastMode::Monitor),
        virtual_token_persisted: has_persisted_screencast_token_for(ScreenCastMode::Virtual),
        token_gated: true,
    }
}

/// Probe live per-source readiness (`[display, virtual]`; both `unsupported` elsewhere).
#[must_use]
pub fn probe_source_statuses() -> Vec<SeatSourceStatus> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        statuses_from_facts(probe_facts())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        statuses_from_facts(SourceProbeFacts::default())
    }
}

/// Result of arming one source for unattended use.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ArmSourceResult {
    pub mode: SourceMode,
    /// `"armed"`, `"already_persisted"`, `"not_required"`, or `"failed"`.
    pub result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// JSON status printed by `plugged-in-agent --arm-unattended`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ArmUnattendedReport {
    pub ok: bool,
    pub os: &'static str,
    pub armed: Vec<ArmSourceResult>,
    pub sources: Vec<SeatSourceStatus>,
}

impl ArmUnattendedReport {
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{\"ok\":false}".to_owned())
    }
}

#[cfg(target_os = "linux")]
fn verify_reopen(mut open: impl FnMut() -> Result<(), String>) -> Result<(), String> {
    open()?;
    open().map_err(|e| format!("ScreenCast could not reopen after setup: {e}"))
}

/// Prepare the physical display without requesting a virtual monitor or input.
#[cfg(target_os = "linux")]
#[must_use]
pub fn arm_display() -> ArmUnattendedReport {
    arm_sources(true)
}

/// Interactive one-time authorization while the user is seated, persisting what unattended
/// sessions need later:
/// - Linux: runs the `xdg-desktop-portal` ScreenCast consent flow for `display` (Monitor) and
///   `virtual` (Virtual) modes and persists both restore tokens (`ExplicitlyRevoked`).
/// - macOS: requests Screen Recording consent (`CGVirtualDisplay` needs no further token).
#[must_use]
pub fn arm_unattended_sources() -> ArmUnattendedReport {
    arm_sources(false)
}

fn arm_sources(_display_only: bool) -> ArmUnattendedReport {
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "macos")),
        allow(unused_mut)
    )]
    let mut armed: Vec<ArmSourceResult> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        use crate::linux::{
            LinuxScreenCastSession, ScreenCastMode, has_persisted_screencast_token_for,
        };
        for (mode, cast) in [
            (SourceMode::Display, ScreenCastMode::Monitor),
            (SourceMode::Virtual, ScreenCastMode::Virtual),
        ] {
            if _display_only && cast == ScreenCastMode::Virtual {
                continue;
            }
            let persisted = has_persisted_screencast_token_for(cast);
            let result = verify_reopen(|| {
                let session = LinuxScreenCastSession::start_with_mode(cast, false)
                    .map_err(|e| e.to_string())?;
                drop(session);
                if has_persisted_screencast_token_for(cast) {
                    Ok(())
                } else {
                    Err("portal returned no persistent grant".to_owned())
                }
            });
            armed.push(ArmSourceResult {
                mode,
                result: match (&result, persisted) {
                    (Err(_), _) => "failed",
                    (Ok(()), true) => "already_persisted",
                    (Ok(()), false) => "armed",
                },
                error: result.err(),
            });
        }
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `CGRequestScreenCaptureAccess` only registers / prompts Screen Recording TCC.
        let granted = unsafe { crate::macos::ffi::CGRequestScreenCaptureAccess() };
        for mode in [SourceMode::Display, SourceMode::Virtual] {
            armed.push(ArmSourceResult {
                mode,
                result: if granted { "not_required" } else { "failed" },
                error: (!granted).then(|| "Screen Recording consent not granted".to_owned()),
            });
        }
    }
    let sources = probe_source_statuses();
    let ok = !armed.is_empty() && armed.iter().all(|a| a.result != "failed");
    ArmUnattendedReport {
        ok,
        os: std::env::consts::OS,
        armed,
        sources,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn setup_checks_reopening_and_stops_on_denial() {
        let mut calls = 0;
        let result = verify_reopen(|| {
            calls += 1;
            if calls == 1 {
                Ok(())
            } else {
                Err("stale bus".into())
            }
        });
        assert_eq!(calls, 2);
        assert!(result.unwrap_err().contains("stale bus"));
        calls = 0;
        let result = verify_reopen(|| {
            calls += 1;
            Err("denied".into())
        });
        assert_eq!(calls, 1);
        assert_eq!(result, Err("denied".into()));
    }

    fn mac(f: impl FnOnce(&mut SourceProbeFacts)) -> Vec<SeatSourceStatus> {
        let mut facts = SourceProbeFacts {
            gui_session: true,
            capture_consent: true,
            virtual_supported: true,
            ..SourceProbeFacts::default()
        };
        f(&mut facts);
        statuses_from_facts(facts)
    }

    #[test]
    fn macos_facts_map_to_display_and_virtual_readiness() {
        let awake = mac(|_| {});
        assert_eq!(awake[0].readiness, SourceReadiness::Ready);
        assert_eq!(awake[1].readiness, SourceReadiness::Ready);
        let asleep = mac(|f| f.display_asleep = true);
        assert_eq!(asleep[0].readiness, SourceReadiness::DisplayAsleep);
        assert_eq!(
            asleep[1].readiness,
            SourceReadiness::Ready,
            "virtual survives panel sleep"
        );
        let lid = mac(|f| f.headless = true);
        assert_eq!(lid[0].readiness, SourceReadiness::DisplayAsleep);
        let locked = mac(|f| f.screen_locked = true);
        assert_eq!(locked[0].readiness, SourceReadiness::Locked);
        let no_tcc = mac(|f| f.capture_consent = false);
        assert_eq!(no_tcc[0].readiness, SourceReadiness::NeedsConsent);
        assert_eq!(no_tcc[1].readiness, SourceReadiness::NeedsConsent);
        let no_gui = mac(|f| f.gui_session = false);
        assert_eq!(no_gui[0].readiness, SourceReadiness::NoGuiSession);
    }

    #[test]
    fn linux_facts_are_token_gated() {
        let base = SourceProbeFacts {
            gui_session: true,
            capture_consent: true,
            virtual_supported: true,
            token_gated: true,
            ..SourceProbeFacts::default()
        };
        let none = statuses_from_facts(base);
        assert_eq!(none[0].readiness, SourceReadiness::NeedsConsent);
        assert_eq!(none[1].readiness, SourceReadiness::NeedsConsent);
        let virt = statuses_from_facts(SourceProbeFacts {
            virtual_token_persisted: true,
            ..base
        });
        assert_eq!(virt[1].readiness, SourceReadiness::Ready);
        assert!(virt[1].token_persisted);
        assert_eq!(virt[0].readiness, SourceReadiness::NeedsConsent);
    }

    #[test]
    fn physical_wake_policy_env_parsing() {
        assert!(!PhysicalWakePolicy::from_env_value(None).allow_physical_wake);
        assert!(!PhysicalWakePolicy::from_env_value(Some("never")).allow_physical_wake);
        let opt_in = PhysicalWakePolicy::from_env_value(Some("opt_in"));
        assert!(opt_in.allow_physical_wake);
        assert!(
            opt_in
                .for_source(SourceMode::Display, true)
                .allow_physical_wake
        );
        assert!(
            !opt_in
                .for_source(SourceMode::Virtual, true)
                .allow_physical_wake
        );
        assert!(
            !opt_in
                .for_source(SourceMode::Display, false)
                .allow_physical_wake
        );
    }

    #[test]
    fn arm_report_serializes_json_status() {
        let report = ArmUnattendedReport {
            ok: true,
            os: "linux",
            armed: vec![ArmSourceResult {
                mode: SourceMode::Virtual,
                result: "armed",
                error: None,
            }],
            sources: statuses_from_facts(SourceProbeFacts::default()),
        };
        let v: serde_json::Value = serde_json::from_str(&report.to_json()).expect("json");
        assert_eq!(v["ok"], true);
        assert_eq!(v["armed"][0]["mode"], "virtual");
        assert_eq!(v["armed"][0]["result"], "armed");
        assert_eq!(v["sources"][1]["mode"], "virtual");
    }

    #[test]
    fn live_probe_returns_display_and_virtual() {
        let s = probe_source_statuses();
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].mode, SourceMode::Display);
        assert_eq!(s[1].mode, SourceMode::Virtual);
    }
}
