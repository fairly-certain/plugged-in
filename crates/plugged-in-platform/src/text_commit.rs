//! Pure cross-platform planners for direct OS Unicode text injection.
//!
//! - macOS uses Quartz `CGEventKeyboardSetUnicodeString` with UTF-16 chunks capped at
//!   [`MACOS_MAX_UNICODE_EVENT_UTF16_UNITS`] units without ever splitting surrogate pairs.
//! - Linux Wayland EIS emits direct US-ANSI `evdev` keycodes for printable ASCII and
//!   ISO 14755 (`Ctrl+Shift+U` + hex + `Enter`) sequences for non-ASCII scalars with
//!   strictly balanced press/release pairs.

/// Hard limit on UTF-16 code units attached to a single macOS
/// `CGEventKeyboardSetUnicodeString` event.
pub const MACOS_MAX_UNICODE_EVENT_UTF16_UNITS: usize = 20;

const EVDEV_KEY_BACKSPACE: u32 = 14;
const EVDEV_KEY_TAB: u32 = 15;
const EVDEV_KEY_U: u32 = 22;
const EVDEV_KEY_ENTER: u32 = 28;
const EVDEV_KEY_LEFTCTRL: u32 = 29;
const EVDEV_KEY_LEFTSHIFT: u32 = 42;
const EVDEV_KEY_DELETE: u32 = 111;

/// Single step in a planned macOS Unicode text commit sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MacTextStep {
    /// Post a Return virtual key press and release (`kVK_Return = 0x24`).
    Return,
    /// Post a Tab virtual key press and release (`kVK_Tab = 0x30`).
    Tab,
    /// Post a Backspace/Delete virtual key press and release (`kVK_Delete = 0x33`).
    Backspace,
    /// Post a Forward Delete virtual key press and release (`kVK_ForwardDelete = 0x75`).
    ForwardDelete,
    /// Post a Unicode keyboard event carrying up to
    /// [`MACOS_MAX_UNICODE_EVENT_UTF16_UNITS`] UTF-16 code units.
    UnicodeChunk(Vec<u16>),
}

/// Plan a UTF-8 string into macOS Quartz keyboard text-commit steps.
///
/// - Strips `'\0'` and other C0 control characters (except `\n`, `\r`, `\t`, `\x08`, `\x7f`).
/// - Collapses `\r\n` and standalone `\r` into [`MacTextStep::Return`].
/// - Maps `\t` to [`MacTextStep::Tab`].
/// - Maps `\x08` (ASCII Backspace) to [`MacTextStep::Backspace`].
/// - Maps `\x7f` (ASCII DEL) to [`MacTextStep::ForwardDelete`].
/// - Packs contiguous non-control Unicode scalars into UTF-16 chunks of at most
///   [`MACOS_MAX_UNICODE_EVENT_UTF16_UNITS`] code units without splitting surrogate pairs.
pub fn plan_macos_text_steps(text: &str) -> Vec<MacTextStep> {
    let mut steps = Vec::new();
    let mut chunk: Vec<u16> = Vec::new();
    let mut chars = text.chars().peekable();
    let mut utf16_buf = [0u16; 2];

    let flush_chunk = |chunk: &mut Vec<u16>, steps: &mut Vec<MacTextStep>| {
        if !chunk.is_empty() {
            steps.push(MacTextStep::UnicodeChunk(std::mem::take(chunk)));
        }
    };

    while let Some(ch) = chars.next() {
        match ch {
            '\0' => continue,
            '\r' => {
                let _ = chars.next_if_eq(&'\n');
                flush_chunk(&mut chunk, &mut steps);
                steps.push(MacTextStep::Return);
            }
            '\n' => {
                flush_chunk(&mut chunk, &mut steps);
                steps.push(MacTextStep::Return);
            }
            '\t' => {
                flush_chunk(&mut chunk, &mut steps);
                steps.push(MacTextStep::Tab);
            }
            '\x08' => {
                flush_chunk(&mut chunk, &mut steps);
                steps.push(MacTextStep::Backspace);
            }
            '\x7f' => {
                flush_chunk(&mut chunk, &mut steps);
                steps.push(MacTextStep::ForwardDelete);
            }
            c if c.is_control() => continue,
            c => {
                let encoded = c.encode_utf16(&mut utf16_buf);
                if !chunk.is_empty()
                    && chunk.len() + encoded.len() > MACOS_MAX_UNICODE_EVENT_UTF16_UNITS
                {
                    flush_chunk(&mut chunk, &mut steps);
                }
                chunk.extend_from_slice(encoded);
            }
        }
    }

    flush_chunk(&mut chunk, &mut steps);
    steps
}

/// Single discrete Linux `evdev` key transition for text injection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxKeyStep {
    pub evdev_code: u32,
    pub pressed: bool,
}

#[inline]
fn push_tap(steps: &mut Vec<LinuxKeyStep>, evdev_code: u32) {
    steps.push(LinuxKeyStep {
        evdev_code,
        pressed: true,
    });
    steps.push(LinuxKeyStep {
        evdev_code,
        pressed: false,
    });
}

#[inline]
fn push_shifted_tap(steps: &mut Vec<LinuxKeyStep>, evdev_code: u32) {
    steps.push(LinuxKeyStep {
        evdev_code: EVDEV_KEY_LEFTSHIFT,
        pressed: true,
    });
    steps.push(LinuxKeyStep {
        evdev_code,
        pressed: true,
    });
    steps.push(LinuxKeyStep {
        evdev_code,
        pressed: false,
    });
    steps.push(LinuxKeyStep {
        evdev_code: EVDEV_KEY_LEFTSHIFT,
        pressed: false,
    });
}

/// Map a printable US-ANSI ASCII character (`0x20..=0x7E`) to `(evdev_code, needs_shift)`.
const fn us_ansi_ascii_to_evdev(ch: char) -> Option<(u32, bool)> {
    match ch {
        ' ' => Some((57, false)),
        'a' => Some((30, false)),
        'b' => Some((48, false)),
        'c' => Some((46, false)),
        'd' => Some((32, false)),
        'e' => Some((18, false)),
        'f' => Some((33, false)),
        'g' => Some((34, false)),
        'h' => Some((35, false)),
        'i' => Some((23, false)),
        'j' => Some((36, false)),
        'k' => Some((37, false)),
        'l' => Some((38, false)),
        'm' => Some((50, false)),
        'n' => Some((49, false)),
        'o' => Some((24, false)),
        'p' => Some((25, false)),
        'q' => Some((16, false)),
        'r' => Some((19, false)),
        's' => Some((31, false)),
        't' => Some((20, false)),
        'u' => Some((22, false)),
        'v' => Some((47, false)),
        'w' => Some((17, false)),
        'x' => Some((45, false)),
        'y' => Some((21, false)),
        'z' => Some((44, false)),
        'A' => Some((30, true)),
        'B' => Some((48, true)),
        'C' => Some((46, true)),
        'D' => Some((32, true)),
        'E' => Some((18, true)),
        'F' => Some((33, true)),
        'G' => Some((34, true)),
        'H' => Some((35, true)),
        'I' => Some((23, true)),
        'J' => Some((36, true)),
        'K' => Some((37, true)),
        'L' => Some((38, true)),
        'M' => Some((50, true)),
        'N' => Some((49, true)),
        'O' => Some((24, true)),
        'P' => Some((25, true)),
        'Q' => Some((16, true)),
        'R' => Some((19, true)),
        'S' => Some((31, true)),
        'T' => Some((20, true)),
        'U' => Some((22, true)),
        'V' => Some((47, true)),
        'W' => Some((17, true)),
        'X' => Some((45, true)),
        'Y' => Some((21, true)),
        'Z' => Some((44, true)),
        '1' => Some((2, false)),
        '2' => Some((3, false)),
        '3' => Some((4, false)),
        '4' => Some((5, false)),
        '5' => Some((6, false)),
        '6' => Some((7, false)),
        '7' => Some((8, false)),
        '8' => Some((9, false)),
        '9' => Some((10, false)),
        '0' => Some((11, false)),
        '!' => Some((2, true)),
        '@' => Some((3, true)),
        '#' => Some((4, true)),
        '$' => Some((5, true)),
        '%' => Some((6, true)),
        '^' => Some((7, true)),
        '&' => Some((8, true)),
        '*' => Some((9, true)),
        '(' => Some((10, true)),
        ')' => Some((11, true)),
        '-' => Some((12, false)),
        '_' => Some((12, true)),
        '=' => Some((13, false)),
        '+' => Some((13, true)),
        '[' => Some((26, false)),
        '{' => Some((26, true)),
        ']' => Some((27, false)),
        '}' => Some((27, true)),
        '\\' => Some((43, false)),
        '|' => Some((43, true)),
        ';' => Some((39, false)),
        ':' => Some((39, true)),
        '\'' => Some((40, false)),
        '"' => Some((40, true)),
        '`' => Some((41, false)),
        '~' => Some((41, true)),
        ',' => Some((51, false)),
        '<' => Some((51, true)),
        '.' => Some((52, false)),
        '>' => Some((52, true)),
        '/' => Some((53, false)),
        '?' => Some((53, true)),
        _ => None,
    }
}

/// Plan a UTF-8 string into Linux `evdev` key transitions suitable for `ei_keyboard`.
///
/// - Strips `'\0'` and other C0 controls (`< 0x20` except `\n`, `\r`, `\t`, `\x08`).
/// - Collapses `\r\n` and standalone `\r` into `KEY_ENTER` (`28`).
/// - Maps `\t` to `KEY_TAB` (`15`).
/// - Maps `\x08` (ASCII Backspace) to `KEY_BACKSPACE` (`14`).
/// - Maps `\x7f` (ASCII DEL) to `KEY_DELETE` (`111`).
/// - Maps printable US-ANSI ASCII (`0x20..=0x7E`) directly to evdev keycodes (wrapping shifted
///   characters in `KEY_LEFTSHIFT` down/up).
/// - Maps non-ASCII Unicode scalars to ISO 14755 `Ctrl+Shift+U` + lowercase hex digits +
///   `KEY_ENTER` with strictly balanced press/release pairs.
pub fn plan_linux_text_steps(text: &str) -> Vec<LinuxKeyStep> {
    let mut steps = Vec::new();
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\0' => continue,
            '\r' => {
                let _ = chars.next_if_eq(&'\n');
                push_tap(&mut steps, EVDEV_KEY_ENTER);
            }
            '\n' => push_tap(&mut steps, EVDEV_KEY_ENTER),
            '\t' => push_tap(&mut steps, EVDEV_KEY_TAB),
            '\x08' => push_tap(&mut steps, EVDEV_KEY_BACKSPACE),
            '\x7f' => push_tap(&mut steps, EVDEV_KEY_DELETE),
            c if (c as u32) < 0x20 => continue,
            c if (0x20..=0x7E).contains(&(c as u32)) => {
                if let Some((code, shift)) = us_ansi_ascii_to_evdev(c) {
                    if shift {
                        push_shifted_tap(&mut steps, code);
                    } else {
                        push_tap(&mut steps, code);
                    }
                }
            }
            c => {
                // ISO 14755: Ctrl+Shift+U, lowercase hex codepoint digits, Enter.
                steps.push(LinuxKeyStep {
                    evdev_code: EVDEV_KEY_LEFTCTRL,
                    pressed: true,
                });
                steps.push(LinuxKeyStep {
                    evdev_code: EVDEV_KEY_LEFTSHIFT,
                    pressed: true,
                });
                steps.push(LinuxKeyStep {
                    evdev_code: EVDEV_KEY_U,
                    pressed: true,
                });
                steps.push(LinuxKeyStep {
                    evdev_code: EVDEV_KEY_U,
                    pressed: false,
                });
                steps.push(LinuxKeyStep {
                    evdev_code: EVDEV_KEY_LEFTSHIFT,
                    pressed: false,
                });
                steps.push(LinuxKeyStep {
                    evdev_code: EVDEV_KEY_LEFTCTRL,
                    pressed: false,
                });
                for hex in format!("{:x}", c as u32).chars() {
                    if let Some((code, _)) = us_ansi_ascii_to_evdev(hex) {
                        push_tap(&mut steps, code);
                    }
                }
                push_tap(&mut steps, EVDEV_KEY_ENTER);
            }
        }
    }

    steps
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn decode_macos_chunks(steps: &[MacTextStep]) -> Vec<String> {
        steps
            .iter()
            .filter_map(|step| match step {
                MacTextStep::UnicodeChunk(units) => Some(
                    String::from_utf16(units).expect("valid UTF-16 chunk (no split surrogates)"),
                ),
                MacTextStep::Return
                | MacTextStep::Tab
                | MacTextStep::Backspace
                | MacTextStep::ForwardDelete => None,
            })
            .collect()
    }

    fn assert_balanced_linux_steps(steps: &[LinuxKeyStep]) {
        let mut counts: HashMap<u32, i32> = HashMap::new();
        for step in steps {
            let entry = counts.entry(step.evdev_code).or_insert(0);
            if step.pressed {
                *entry += 1;
            } else {
                *entry -= 1;
            }
            assert!(
                *entry >= 0,
                "key {} released more times than pressed",
                step.evdev_code
            );
        }
        for (code, balance) in counts {
            assert_eq!(balance, 0, "key {code} left stuck with balance {balance}");
        }
    }

    #[test]
    fn macos_planner_handles_irish_fadas_polish_controls_and_empty() {
        assert!(plan_macos_text_steps("").is_empty());
        assert!(plan_macos_text_steps("\0\x01\x1f").is_empty());

        let micheal = plan_macos_text_steps("Micheál");
        assert_eq!(decode_macos_chunks(&micheal), vec!["Micheál"]);

        let polish = plan_macos_text_steps("Zażółć gęślą jaźń");
        assert_eq!(decode_macos_chunks(&polish), vec!["Zażółć gęślą jaźń"]);

        let mixed = plan_macos_text_steps("a\0b\r\nc\rd\ne\tf\x07g");
        assert_eq!(
            mixed,
            vec![
                MacTextStep::UnicodeChunk("ab".encode_utf16().collect()),
                MacTextStep::Return,
                MacTextStep::UnicodeChunk("c".encode_utf16().collect()),
                MacTextStep::Return,
                MacTextStep::UnicodeChunk("d".encode_utf16().collect()),
                MacTextStep::Return,
                MacTextStep::UnicodeChunk("e".encode_utf16().collect()),
                MacTextStep::Tab,
                MacTextStep::UnicodeChunk("fg".encode_utf16().collect()),
            ]
        );
    }

    #[test]
    fn macos_planner_chunks_ascii_at_20_utf16_units_and_never_splits_surrogate_pairs() {
        let ascii25 = "abcdefghijklmnopqrstuvwxy";
        assert_eq!(ascii25.len(), 25);
        let steps = plan_macos_text_steps(ascii25);
        assert_eq!(steps.len(), 2);
        match (&steps[0], &steps[1]) {
            (MacTextStep::UnicodeChunk(first), MacTextStep::UnicodeChunk(second)) => {
                assert_eq!(first.len(), 20);
                assert_eq!(second.len(), 5);
                assert_eq!(decode_macos_chunks(&steps).concat(), ascii25);
            }
            other => panic!("unexpected chunks: {other:?}"),
        }

        let boundary = format!("{}🚀", "a".repeat(19));
        let b_steps = plan_macos_text_steps(&boundary);
        assert_eq!(b_steps.len(), 2);
        match (&b_steps[0], &b_steps[1]) {
            (MacTextStep::UnicodeChunk(first), MacTextStep::UnicodeChunk(second)) => {
                assert_eq!(first.len(), 19);
                assert_eq!(second.len(), 2);
                assert_eq!(String::from_utf16(first).unwrap(), "a".repeat(19));
                assert_eq!(String::from_utf16(second).unwrap(), "🚀");
            }
            other => panic!("unexpected surrogate boundary chunks: {other:?}"),
        }
    }

    #[test]
    fn linux_planner_uses_direct_evdev_for_all_printable_ascii_without_ctrl_shift_u() {
        let all_ascii: String = (0x20u8..=0x7E).map(char::from).collect();
        let steps = plan_linux_text_steps(&all_ascii);
        assert!(!steps.is_empty());
        assert_balanced_linux_steps(&steps);
        assert!(
            steps.iter().all(|s| s.evdev_code != EVDEV_KEY_LEFTCTRL),
            "printable US-ANSI ASCII must not use Ctrl+Shift+U"
        );
        // Verify shifted character wraps in KEY_LEFTSHIFT.
        let upper_a = plan_linux_text_steps("A");
        assert_eq!(
            upper_a,
            vec![
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_LEFTSHIFT,
                    pressed: true
                },
                LinuxKeyStep {
                    evdev_code: 30,
                    pressed: true
                },
                LinuxKeyStep {
                    evdev_code: 30,
                    pressed: false
                },
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_LEFTSHIFT,
                    pressed: false
                },
            ]
        );
    }

    #[test]
    fn linux_planner_emits_iso14755_for_unicode_and_balances_all_modifiers() {
        let steps = plan_linux_text_steps("Micheál");
        assert_balanced_linux_steps(&steps);

        let a_acute = plan_linux_text_steps("á");
        assert_balanced_linux_steps(&a_acute);
        assert_eq!(
            a_acute,
            vec![
                // Ctrl+Shift+U
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_LEFTCTRL,
                    pressed: true
                },
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_LEFTSHIFT,
                    pressed: true
                },
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_U,
                    pressed: true
                },
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_U,
                    pressed: false
                },
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_LEFTSHIFT,
                    pressed: false
                },
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_LEFTCTRL,
                    pressed: false
                },
                // 'e' (18)
                LinuxKeyStep {
                    evdev_code: 18,
                    pressed: true
                },
                LinuxKeyStep {
                    evdev_code: 18,
                    pressed: false
                },
                // '1' (2)
                LinuxKeyStep {
                    evdev_code: 2,
                    pressed: true
                },
                LinuxKeyStep {
                    evdev_code: 2,
                    pressed: false
                },
                // Enter (28)
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_ENTER,
                    pressed: true
                },
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_ENTER,
                    pressed: false
                },
            ]
        );

        let slice = &steps[steps.len() - 14..steps.len() - 2];
        assert_eq!(slice, a_acute.as_slice());

        // Polish + emoji + Irish fadas remain balanced.
        let unicode = plan_linux_text_steps("áéíóúÁÉÍÓÚ ł 🚀");
        assert_balanced_linux_steps(&unicode);
    }

    #[test]
    fn linux_planner_collapses_crlf_maps_tab_and_skips_control_chars() {
        let crlf = plan_linux_text_steps("\r\n");
        assert_eq!(
            crlf,
            vec![
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_ENTER,
                    pressed: true
                },
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_ENTER,
                    pressed: false
                },
            ]
        );

        let tab_and_ctrl = plan_linux_text_steps("\0\x07\x1b\t\r");
        assert_eq!(
            tab_and_ctrl,
            vec![
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_TAB,
                    pressed: true
                },
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_TAB,
                    pressed: false
                },
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_ENTER,
                    pressed: true
                },
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_ENTER,
                    pressed: false
                },
            ]
        );
        assert_balanced_linux_steps(&tab_and_ctrl);
    }

    #[test]
    fn planners_map_backspace_and_forward_delete_for_macos_and_linux() {
        assert_eq!(
            plan_macos_text_steps("\x08\x7f"),
            vec![MacTextStep::Backspace, MacTextStep::ForwardDelete]
        );

        let linux_del = plan_linux_text_steps("\x08\x7f");
        assert_eq!(
            linux_del,
            vec![
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_BACKSPACE,
                    pressed: true,
                },
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_BACKSPACE,
                    pressed: false,
                },
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_DELETE,
                    pressed: true,
                },
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_DELETE,
                    pressed: false,
                },
            ]
        );
        assert_balanced_linux_steps(&linux_del);
    }

    #[test]
    fn planners_map_backspace_prefix_for_macos_and_linux() {
        let mac_steps = plan_macos_text_steps("\x08\x08he ");
        assert_eq!(
            mac_steps,
            vec![
                MacTextStep::Backspace,
                MacTextStep::Backspace,
                MacTextStep::UnicodeChunk("he ".encode_utf16().collect()),
            ]
        );

        let linux_steps = plan_linux_text_steps("\x08\x08he ");
        assert_eq!(
            linux_steps,
            vec![
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_BACKSPACE,
                    pressed: true,
                },
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_BACKSPACE,
                    pressed: false,
                },
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_BACKSPACE,
                    pressed: true,
                },
                LinuxKeyStep {
                    evdev_code: EVDEV_KEY_BACKSPACE,
                    pressed: false,
                },
                LinuxKeyStep {
                    evdev_code: 35, // h
                    pressed: true,
                },
                LinuxKeyStep {
                    evdev_code: 35,
                    pressed: false,
                },
                LinuxKeyStep {
                    evdev_code: 18, // e
                    pressed: true,
                },
                LinuxKeyStep {
                    evdev_code: 18,
                    pressed: false,
                },
                LinuxKeyStep {
                    evdev_code: 57, // space
                    pressed: true,
                },
                LinuxKeyStep {
                    evdev_code: 57,
                    pressed: false,
                },
            ]
        );
        assert_balanced_linux_steps(&linux_steps);
    }
}
