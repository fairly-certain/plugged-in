#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# Override with CARGO_CMD=mbx (or CARGO=mbx) in CI, or RUSTUP_TOOLCHAIN=ohm locally.
# Split into words so multi-word values like "cargo +ohm" execute cleanly.
read -r -a CARGO_CMD_ARGS <<< "${CARGO_CMD:-${CARGO:-cargo}}"

FAST=0
if [[ "${1:-}" == "--fast" ]]; then
  FAST=1
fi

echo "==> [1/7] Architecture, clean-room & safety invariants"
grep -q '#!\[forbid(unsafe_code)\]' crates/plugged-in-protocol/src/lib.rs
grep -q '#!\[forbid(unsafe_code)\]' crates/plugged-in-core/src/lib.rs
grep -q '#!\[forbid(unsafe_code)\]' crates/plugged-in-session/src/lib.rs
grep -q '#!\[forbid(unsafe_code)\]' crates/plugged-in-transport/src/lib.rs
grep -q '#!\[forbid(unsafe_code)\]' crates/plugged-in-transport-iroh/src/lib.rs
grep -q '#!\[forbid(unsafe_code)\]' crates/plugged-in-seat/src/lib.rs
grep -q '#!\[forbid(unsafe_code)\]' crates/plugged-in-seat-client/src/lib.rs
grep -q '#!\[forbid(unsafe_code)\]' crates/plugged-in-agent/src/main.rs
# Planted proof that every active clippy.toml disallowed-methods path resolves and fires
# (a typo or dropped dependency there otherwise fails silently).
bash lint/planted/check.sh
# Path dependencies must stay inside this checkout; --self-test plants an escaping path dep
# and a local file:// git source and proves both are rejected.
python3 scripts/check-path-deps.py --self-test
python3 scripts/check-path-deps.py
# ast-grep structural guards (rule self-tests + scan with unused suppressions as errors).
# Skips with a warning when ast-grep is absent locally; hard-fails whenever CI is set.
bash scripts/ast-grep.sh
# Offline public-API leak guard (no quinn/noq/iroh/tokio types in transport/protocol/lean-core signatures)
python3 scripts/check-external-types.py
# Bidirectional C-header + JNI symbol drift guard (self-test then repository check)
python3 scripts/check-ffi-symbols.py --self-test
python3 scripts/check-ffi-symbols.py
# macOS seat.sock code-signing identifier & certificate priority contract guard
python3 scripts/check-macos-codesign-contract.py
if cargo tree -p plugged-in-core --edges normal | grep -Eq '\b(wgpu|winit|rune)\b'; then
  echo "FAIL: plugged-in-core must not depend on wgpu/winit/rune" >&2
  exit 1
fi
if cargo tree -p plugged-in-core --no-default-features --edges normal | grep -Eq '\b(quinn|tokio|wgpu|winit|rune|aws-lc-rs)\b'; then
  echo "FAIL: plugged-in-core --no-default-features must stay lightweight (no quinn/tokio/wgpu/rune)" >&2
  exit 1
fi
if cargo tree -p plugged-in-session --edges normal | grep -Eq '\b(wgpu|winit|rune)\b'; then
  echo "FAIL: plugged-in-session must stay UI/GPU-agnostic (no wgpu/winit/rune)" >&2
  exit 1
fi
# Tier 3 `LegPair::Iroh` is behind the default-on `iroh-wan` feature; opting out must stay iroh-free.
if cargo tree -p plugged-in-session --no-default-features --edges normal | grep -Eq '\biroh v'; then
  echo "FAIL: plugged-in-session --no-default-features must not depend on iroh (iroh-wan opt-out)" >&2
  exit 1
fi
if cargo tree -p plugged-in-transport -p plugged-in-core -p plugged-in-wgpu --edges normal | grep -Eq '\biroh v'; then
  echo "FAIL: default desktop/core/transport crates must never depend on iroh" >&2
  exit 1
fi
# Ensure no non-test code in crates/ uses `seq = 0` for ReleaseAll or skips epoch fencing
if grep -rn 'InputEvent::new(0, 0, InputKind::ReleaseAll' crates/; then
  echo "FAIL: ReleaseAll must never use seq=0" >&2
  exit 1
fi
if cargo tree --edges normal | grep -Eq '\bring v'; then
  echo "FAIL: workspace must use aws-lc-rs (not ring) for TLS/QUIC/PKI" >&2
  exit 1
fi
if cargo tree -p plugged-in-transport --no-default-features --edges normal -i rustls -e features | grep -q 'feature "tls12"'; then
  echo "FAIL: plugged-in-transport core QUIC transport must stay TLS 1.3-only (no rustls tls12 feature)" >&2
  exit 1
fi
# Production viewers must build FrameReassembler exclusively via `new_viewer_reassembler()`
# (which binds REASSEMBLER_MAX_IN_FLIGHT_FRAMES and DEFAULT_REORDER_GRACE_US), keep the decode
# queue compile-time coupled to the reassembler budget, and keep VideoToolbox rate multiplier
# in `(1.0, 1.5]`.
python3 - <<'PY'
import pathlib, re, sys

RAW_STR_RE = re.compile(r'(?:b|c)?r(#*)"')

def strip_comments_and_strings(src: str) -> str:
    """Replace Rust comments and string/char literals with spaces (preserving newlines) so
    brace counting and identifier matching never misfire on comments or literals."""
    out = []
    i, n = 0, len(src)
    block_depth = 0
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                out.append("  ")
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                out.append("  ")
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            out.append("  ")
            i += 2
            continue
        # Raw strings: r"...", r#"..."#, br"...", cr#"..."#
        raw_m = RAW_STR_RE.match(src, i) if ch in ("r", "b", "c") else None
        if raw_m and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            hashes = raw_m.group(1)
            end_delim = '"' + hashes
            start_len = len(raw_m.group(0))
            out.append(" " * start_len)
            i += start_len
            while i < n and not src.startswith(end_delim, i):
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append(" " * len(end_delim))
                i += len(end_delim)
            continue
        # Char literals: 'a', '\'', '"', '{', '}' (distinct from lifetimes like 'a / 'static)
        if ch == "'":
            if i + 2 < n and src[i + 1] == "\\" and i + 3 < n and src[i + 3] == "'":
                out.append("    ")
                i += 4
                continue
            if i + 2 < n and src[i + 1] != "'" and src[i + 1] != "\\" and src[i + 2] == "'":
                out.append("   ")
                i += 3
                continue
        if ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    out.append("\n" if src[i + 1] == "\n" else "  ")
                    i += 2
                elif src[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)

def strip_cfg_test_items(code: str) -> str:
    """Skip only the individual item (semi-colon terminated or brace-delimited block) following
    each `#[cfg(test)]` attribute, then resume scanning subsequent production code."""
    out = []
    i, n = 0, len(code)
    cfg_re = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
    while i < n:
        m = cfg_re.search(code, i)
        if not m:
            out.append(code[i:])
            break
        out.append(code[i : m.start()])
        j = m.end()
        # Skip any stacked outer attributes (#[...]) before the annotated item.
        while j < n:
            while j < n and code[j].isspace():
                j += 1
            if j + 1 < n and code[j] == "#" and code[j + 1] == "[":
                depth = 0
                while j < n:
                    if code[j] == "[":
                        depth += 1
                    elif code[j] == "]":
                        depth -= 1
                        if depth == 0:
                            j += 1
                            break
                    j += 1
            else:
                break
        # Advance past the single item: either to top-level `;` or matching `{ ... }`.
        paren_depth = 0
        bracket_depth = 0
        brace_depth = 0
        seen_brace = False
        while j < n:
            c = code[j]
            if c == "(":
                paren_depth += 1
            elif c == ")":
                paren_depth = max(0, paren_depth - 1)
            elif c == "[":
                bracket_depth += 1
            elif c == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif c == "{":
                brace_depth += 1
                seen_brace = True
            elif c == "}":
                brace_depth = max(0, brace_depth - 1)
                if seen_brace and brace_depth == 0:
                    j += 1
                    break
            elif c == ";" and paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
                j += 1
                break
            j += 1
        i = j
    return "".join(out)

def prod_code(src: str) -> str:
    return strip_cfg_test_items(strip_comments_and_strings(src))

# Self-test: a top-of-file `#[cfg(test)] use ...;` must NOT mask later production code, while
# `#[cfg(test)] mod tests { ... }` IS excluded even when char/string literals contain braces.
_probe = prod_code(
    "#[cfg(test)]\nuse foo::bar;\nfn prod() { let _c = '\"'; FrameReassembler::new(1); }\n"
    "#[cfg(test)]\nmod tests { fn t() { let _b = '}'; FrameReassembler::new(2); } }\n"
    "fn after() { let _x = 1; }\n"
)
assert "FrameReassembler::new(1)" in _probe, "self-test failed: masked production code after cfg(test) use"
assert "FrameReassembler::new(2)" not in _probe, "self-test failed: leaked cfg(test) mod body"
assert "fn after()" in _probe, "self-test failed: stopped scanning after cfg(test) mod"

viewer_src = prod_code(
    pathlib.Path("crates/plugged-in-session/src/viewer.rs").read_text(encoding="utf-8")
)
fn_match = re.search(
    r"pub\(crate\)\s+fn\s+new_viewer_reassembler\s*\(\s*\)\s*->\s*FrameReassembler\s*\{([^}]*)\}",
    viewer_src,
    re.S,
)
if not fn_match:
    sys.exit("FAIL: new_viewer_reassembler() constructor not found in viewer.rs")
fn_body = re.sub(r"\s+", "", fn_match.group(1))
expected_body = (
    "FrameReassembler::new(REASSEMBLER_MAX_IN_FLIGHT_FRAMES)"
    ".with_reorder_grace_us(plugged_in_media::DEFAULT_REORDER_GRACE_US)"
)
if fn_body != expected_body:
    sys.exit(f"FAIL: new_viewer_reassembler() body drifted: {fn_body!r} != {expected_body!r}")

session_prod_by_path: dict[pathlib.Path, str] = {}
for rs in sorted(pathlib.Path("crates/plugged-in-session/src").rglob("*.rs")):
    prod = prod_code(rs.read_text(encoding="utf-8"))
    session_prod_by_path[rs] = prod
    if rs.name == "viewer.rs" and rs.parent.name == "src":
        prod = prod[: fn_match.start()] + prod[fn_match.end() :]
    if re.search(r"\bwith_reorder_grace_us\s*\(", prod):
        sys.exit(f"FAIL: direct with_reorder_grace_us(...) in production code {rs}; use new_viewer_reassembler()")
    if re.search(r"\bFrameReassembler::new\s*\(", prod):
        sys.exit(f"FAIL: direct FrameReassembler::new(...) in production code {rs}; use new_viewer_reassembler()")

pinned_viewer = prod_code(
    pathlib.Path("crates/plugged-in-session/src/pinned/viewer.rs").read_text(encoding="utf-8")
)
if not re.search(
    r"assert!\(\s*MAX_DECODE_QUEUE_FRAMES\s*>=\s*crate::viewer::REASSEMBLER_MAX_IN_FLIGHT_FRAMES\s*\)",
    pinned_viewer,
):
    sys.exit("FAIL: pinned/viewer.rs missing compile-time MAX_DECODE_QUEUE_FRAMES >= REASSEMBLER_MAX_IN_FLIGHT_FRAMES assert")

types_src = pathlib.Path("crates/plugged-in-media/src/types.rs").read_text(encoding="utf-8")
m = re.search(r"pub const VT_DATA_RATE_LIMIT_DEFAULT_MULTIPLIER:\s*f64\s*=\s*([0-9.]+);", types_src)
if not m:
    sys.exit("FAIL: VT_DATA_RATE_LIMIT_DEFAULT_MULTIPLIER constant not found")
val = float(m.group(1))
if not (1.0 < val <= 1.5):
    sys.exit(f"FAIL: VT_DATA_RATE_LIMIT_DEFAULT_MULTIPLIER={val} must stay in (1.0, 1.5]")

# Linux systemd socket-activation hygiene: never pair an always-listening socket with a
# ConditionEnvironment= gate on the activated service (triggers systemd trigger-limit-hit
# and permanently unlinks seat.sock on GNOME logout/re-login).
linux_install = pathlib.Path("scripts/install-agent-linux.sh").read_text(encoding="utf-8")
sock_m = re.search(r"plugged-in-agent\.socket.*?<<'EOF'\n(.*?)\nEOF", linux_install, re.S)
svc_m = re.search(r"plugged-in-agent\.service.*?<<EOF\n(.*?)\nEOF", linux_install, re.S)
if not sock_m or not svc_m:
    sys.exit("FAIL: plugged-in-agent systemd unit heredocs not found in scripts/install-agent-linux.sh")
sock_unit, svc_unit = sock_m.group(1), svc_m.group(1)
if "PartOf=graphical-session.target" not in sock_unit or "WantedBy=graphical-session.target" not in sock_unit:
    sys.exit("FAIL: plugged-in-agent.socket must bind PartOf and WantedBy to graphical-session.target")
if "WantedBy=sockets.target" in sock_unit:
    sys.exit("FAIL: plugged-in-agent.socket must not use WantedBy=sockets.target")
if "After=graphical-session.target" in sock_unit:
    sys.exit("FAIL: plugged-in-agent.socket must not set After=graphical-session.target (creates ordering cycle via sockets.target -> basic.target -> graphical-session.target)")
if "ConditionEnvironment=" in svc_unit:
    sys.exit("FAIL: socket-activated plugged-in-agent.service must not set ConditionEnvironment= (causes trigger-limit-hit)")

# --- Performance regression static guards ---

def strip_comments_keep_strings(src: str) -> str:
    """Replace Rust comments with spaces (preserving newlines and string/char literals) so
    string-literal CLI flags like `"wl-paste"` and `"--watch"` remain searchable while
    comments cannot produce false negatives."""
    out = []
    i, n = 0, len(src)
    block_depth = 0
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                out.append("  ")
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                out.append("  ")
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            out.append("  ")
            i += 2
            continue
        raw_m = RAW_STR_RE.match(src, i) if ch in ("r", "b", "c") else None
        if raw_m and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            end_delim = '"' + raw_m.group(1)
            end = src.find(end_delim, i + len(raw_m.group(0)))
            if end == -1:
                out.append(src[i:])
                break
            end += len(end_delim)
            out.append(src[i:end])
            i = end
            continue
        if ch == "'":
            if i + 2 < n and src[i + 1] == "\\" and i + 3 < n and src[i + 3] == "'":
                out.append(src[i : i + 4])
                i += 4
                continue
            if i + 2 < n and src[i + 1] != "'" and src[i + 1] != "\\" and src[i + 2] == "'":
                out.append(src[i : i + 3])
                i += 3
                continue
        if ch == '"':
            start = i
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                elif src[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            out.append(src[start:i])
            continue
        out.append(ch)
        i += 1
    return "".join(out)

def prod_code_keep_strings(src: str) -> str:
    """Strip comments and `#[cfg(test)]` items while keeping production string literals."""
    no_comments = strip_comments_keep_strings(src)
    # Build brace-safe mask from comment-and-string-stripped copy (same length except rare `\\\n`).
    masked = strip_comments_and_strings(src)
    cfg_re = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
    cut_ranges = []
    i, n = 0, len(masked)
    while i < n:
        m = cfg_re.search(masked, i)
        if not m:
            break
        start = m.start()
        j = m.end()
        while j < n:
            while j < n and masked[j].isspace():
                j += 1
            if j + 1 < n and masked[j] == "#" and masked[j + 1] == "[":
                depth = 0
                while j < n:
                    if masked[j] == "[":
                        depth += 1
                    elif masked[j] == "]":
                        depth -= 1
                        if depth == 0:
                            j += 1
                            break
                    j += 1
            else:
                break
        paren_depth = 0
        bracket_depth = 0
        brace_depth = 0
        seen_brace = False
        while j < n:
            c = masked[j]
            if c == "(":
                paren_depth += 1
            elif c == ")":
                paren_depth = max(0, paren_depth - 1)
            elif c == "[":
                bracket_depth += 1
            elif c == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif c == "{":
                brace_depth += 1
                seen_brace = True
            elif c == "}":
                brace_depth = max(0, brace_depth - 1)
                if seen_brace and brace_depth == 0:
                    j += 1
                    break
            elif c == ";" and paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
                j += 1
                break
            j += 1
        cut_ranges.append((start, j))
        i = j
    if not cut_ranges:
        return no_comments
    if len(masked) != len(no_comments):
        # Fallback only if source had escaped line continuations inside strings.
        return strip_cfg_test_items(no_comments)
    parts = []
    cursor = 0
    for start, end in cut_ranges:
        parts.append(no_comments[cursor:start])
        cursor = end
    parts.append(no_comments[cursor:])
    return "".join(parts)

def parse_uint_expr(expr: str) -> int | None:
    """Parse a positive integer constant expression with optional `_`, `*`, and `<<`."""
    cleaned = expr.replace("_", "").strip()
    if not re.fullmatch(r"[0-9\s*<()]+", cleaned):
        return None
    if "<<" in cleaned:
        parts = cleaned.split("<<")
        if len(parts) != 2:
            return None
        lhs = parse_uint_expr(parts[0])
        rhs = parse_uint_expr(parts[1])
        if lhs is None or rhs is None:
            return None
        return lhs << rhs
    cleaned = cleaned.strip()
    if cleaned.startswith("(") and cleaned.endswith(")"):
        return parse_uint_expr(cleaned[1:-1])
    total = 1
    for factor in cleaned.split("*"):
        tok = factor.strip()
        if not tok.isdigit():
            return None
        total *= int(tok)
    return total

def check_no_sleep_in_spawn_blocking_prod(prod: str, label: str) -> None:
    for m in re.finditer(r"\bspawn_blocking\s*\(", prod):
        open_idx = m.end() - 1
        depth = 0
        j = open_idx
        while j < len(prod):
            c = prod[j]
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    body = prod[open_idx + 1 : j]
                    if re.search(r"\bthread::sleep\s*\(", body):
                        sys.exit(
                            f"FAIL: {label} calls thread::sleep inside spawn_blocking; "
                            "use DedicatedPacer instead of occupying Tokio blocking threads"
                        )
                    break
            j += 1

def check_no_sleep_in_spawn_blocking(src: str, label: str) -> None:
    check_no_sleep_in_spawn_blocking_prod(prod_code(src), label)

def check_clipboard_wl_paste_watch(src: str) -> None:
    prod = prod_code_keep_strings(src)
    if not re.search(r'"wl-paste"', prod) or not re.search(r'"--watch"', prod):
        sys.exit(
            "FAIL: crates/plugged-in-platform/src/linux/clipboard.rs must retain "
            "wl-paste --watch support (do not revert to unconditional fork polling)"
        )

def check_media_sndbuf_floor(src: str) -> None:
    prod = prod_code(src)
    m = re.search(r"\bBufferProfile::Media\s*=>\s*\(\s*&\s*\[\s*([^,\]]+)", prod)
    if not m:
        sys.exit("FAIL: BufferProfile::Media send buffer ladder not found in net_qos.rs")
    top_tier = parse_uint_expr(m.group(1))
    if top_tier is None or top_tier < 512 * 1024:
        sys.exit(
            f"FAIL: BufferProfile::Media top-tier SO_SNDBUF ({m.group(1).strip()!r}) "
            "must be >= 512 * 1024 (524_288)"
        )

def check_host_no_busy_poll_sleep_prod(prod: str) -> None:
    for m in re.finditer(
        r"\btokio::time::sleep\s*\(\s*(?:(?:std::)?time::)?Duration::from_millis\s*\(\s*([0-9_]+)\s*\)",
        prod,
    ):
        ms = int(m.group(1).replace("_", ""))
        if ms <= 2:
            sys.exit(
                f"FAIL: crates/plugged-in-session/src/pinned/host.rs uses "
                f"tokio::time::sleep(Duration::from_millis({ms})); keep carrier_changed "
                "event-driven with bounded >= 20 ms fallback"
            )
    poll_m = re.search(
        r"\bconst\s+CARRIER_FALLBACK_POLL_INTERVAL\s*:\s*(?:(?:std::)?time::)?Duration\s*=\s*"
        r"(?:(?:std::)?time::)?Duration::from_millis\s*\(\s*([0-9_]+)\s*\)",
        prod,
    )
    if not poll_m:
        sys.exit("FAIL: CARRIER_FALLBACK_POLL_INTERVAL constant not found in pinned/host.rs")
    poll_ms = int(poll_m.group(1).replace("_", ""))
    if poll_ms < 20:
        sys.exit(
            f"FAIL: CARRIER_FALLBACK_POLL_INTERVAL={poll_ms}ms in pinned/host.rs must be >= 20 ms"
        )

def check_host_no_busy_poll_sleep(src: str) -> None:
    check_host_no_busy_poll_sleep_prod(prod_code(src))

def check_pifs_lazy_caches_prod(prod: str) -> None:
    for sym in ("LazyOfferMetadataIndex", "LazyFdCache"):
        if not re.search(rf"\b{sym}\b", prod):
            sys.exit(
                f"FAIL: crates/plugged-in-session/src/pifs_service.rs must keep {sym} "
                "(do not drop 0-RTT metadata or sender FD caching)"
            )

def check_pifs_lazy_caches(src: str) -> None:
    check_pifs_lazy_caches_prod(prod_code(src))

# Guard 1: no thread::sleep inside spawn_blocking in crates/plugged-in-session/src/
for rs, prod in session_prod_by_path.items():
    check_no_sleep_in_spawn_blocking_prod(prod, str(rs))

# Guard 2: wl-paste --watch support required in linux/clipboard.rs
check_clipboard_wl_paste_watch(
    pathlib.Path("crates/plugged-in-platform/src/linux/clipboard.rs").read_text(encoding="utf-8")
)

# Guard 3: BufferProfile::Media top-tier SO_SNDBUF >= 512 * 1024 in net_qos.rs
check_media_sndbuf_floor(
    pathlib.Path("crates/plugged-in-platform/src/net_qos.rs").read_text(encoding="utf-8")
)

# Guard 4: no tokio::time::sleep(from_millis(<=2)) busy-poll loops in pinned/host.rs
check_host_no_busy_poll_sleep_prod(
    session_prod_by_path[pathlib.Path("crates/plugged-in-session/src/pinned/host.rs")]
)

# Guard 5: LazyOfferMetadataIndex and LazyFdCache retained in pifs_service.rs
check_pifs_lazy_caches_prod(
    session_prod_by_path[pathlib.Path("crates/plugged-in-session/src/pifs_service.rs")]
)
PY
echo "    OK: forbid(unsafe_code), external-types guard, lean core split, zero UI/GPU deps in core+session, aws-lc-rs/TLS1.3-only, clean ReleaseAll seq, hill-climb invariants"

echo "==> [2/7] License, advisory, ban & source hygiene (cargo-deny)"
if command -v cargo-deny >/dev/null 2>&1; then
  # All four checks, with stale `skip`/`ignore` entries and advisories that the database no
  # longer reports promoted to errors, so a fixed advisory or wildcard cannot linger as an
  # unexamined exception.
  cargo deny check --deny advisory-not-detected --deny unnecessary-skip
elif [[ "${CI:-}" == "1" || "${CI:-}" == "true" ]]; then
  echo "FAIL: cargo-deny is required when CI is set" >&2
  exit 1
else
  echo "    (skip: cargo-deny not installed on this host)"
fi

echo "==> [2b/7] Formatting (cargo fmt --check)"
cargo fmt --all -- --check

if [[ "$FAST" == "1" ]]; then
  if [[ "${CI:-}" == "1" || "${CI:-}" == "true" || "${GITHUB_ACTIONS:-}" == "true" ]]; then
    echo "==> [3/7] Clippy (all targets, all features, -D warnings)"
    "${CARGO_CMD_ARGS[@]}" clippy --workspace --all-targets --all-features -- -D warnings

    echo "==> [4/7] Fast unit & integration tests (all features + explicit 6-test matrix guard)"
    bash scripts/test-workspace.sh --fast --all-features
    phase6_log="$(mktemp "${TMPDIR:-/tmp}/plugged-in-phase6-check.XXXXXX.log")"
    trap 'rm -f "$phase6_log"' EXIT
    "${CARGO_CMD_ARGS[@]}" test -p plugged-in-session --test phase6_multispeed_hillclimb -- --test-threads=2 | tee "$phase6_log"
    grep -F "test result: ok. 6 passed; 0 failed;" "$phase6_log"
    rm -f "$phase6_log"
  else
    echo "==> [3/7] Clippy (workspace excluding plugged-in-bench, all targets, -D warnings)"
    "${CARGO_CMD_ARGS[@]}" clippy --workspace --exclude plugged-in-bench --all-targets -- -D warnings

    echo "==> [4/7] Fast unit tests (workspace excluding plugged-in-bench)"
    bash scripts/test-workspace.sh --fast
  fi
  echo "Fast check complete."
  exit 0
fi

echo "==> [3/7] Clippy (all targets, all features, -D warnings)"
"${CARGO_CMD_ARGS[@]}" clippy --workspace --all-targets --all-features -- -D warnings

echo "==> [4/7] Unit & integration tests (all features + 6-test multi-speed matrix)"
bash scripts/test-workspace.sh --all-features
phase6_log="$(mktemp "${TMPDIR:-/tmp}/plugged-in-phase6-check.XXXXXX.log")"
trap 'rm -f "$phase6_log"' EXIT
"${CARGO_CMD_ARGS[@]}" test -p plugged-in-session --test phase6_multispeed_hillclimb -- --test-threads=2 | tee "$phase6_log"
grep -F "test result: ok. 6 passed; 0 failed;" "$phase6_log"
rm -f "$phase6_log"

DIST_CARGO_ENV=(env -u RUSTUP_TOOLCHAIN -u RUSTFLAGS -u CARGO_BUILD_BUILD_DIR)

echo "==> [5/7] Tier-1 + Realistic Workload Regression Suite"
"${DIST_CARGO_ENV[@]}" "${CARGO_CMD_ARGS[@]}" run --profile fast -p plugged-in-bench -- suite

echo "==> [6/7] OPTv4 Network Diagnosis Gate"
"${DIST_CARGO_ENV[@]}" "${CARGO_CMD_ARGS[@]}" run --profile fast -p plugged-in-bench -- diagnose

echo "==> [7/7] Domain-Randomized 4-Axis Fuzz Netem Gate (20 seeds)"
"${DIST_CARGO_ENV[@]}" "${CARGO_CMD_ARGS[@]}" run --profile fast -p plugged-in-bench -- fuzz-netem --seeds 20 --duration-s 10 --gate

echo "ALL CHECKS PASSED."
