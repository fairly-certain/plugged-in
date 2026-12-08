#!/usr/bin/env python3
"""Fast, offline external-type leak guard for plugged-in public APIs.

Complements the nightly `cargo +nightly check-external-types` CI job with a
stdlib-only scanner that runs in well under a second and needs no toolchain:

1. Validates `[package.metadata.cargo_check_external_types]` in the
   `plugged-in-transport` and `plugged-in-protocol` manifests (parses with
   `tomllib`, and rejects forbidden crate prefixes such as `quinn::*`).
2. Lexes Rust sources (blanking comments, doc comments, and string contents),
   strips `#[cfg(test)]` items (and, for `plugged-in-core`, `engine`-gated
   items), then scans every public signature (`pub fn`, `pub struct` public
   fields, `pub enum` variants, `pub trait` items, `pub type`, `pub use`,
   `pub const`/`static`) for forbidden crate paths, including bare names
   imported via `use forbidden_crate::...`.

Usage:
    python3 scripts/check-external-types.py            # check the repository
    python3 scripts/check-external-types.py --self-test  # verify the scanner
"""

from __future__ import annotations

import argparse
import bisect
import re
import sys
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

FORBIDDEN_METADATA_PREFIXES = frozenset(
    {"quinn", "noq", "noq_proto", "iroh", "tokio", "wgpu", "winit", "rune"}
)

METADATA_MANIFESTS = (
    "crates/plugged-in-transport/Cargo.toml",
    "crates/plugged-in-transport-iroh/Cargo.toml",
    "crates/plugged-in-protocol/Cargo.toml",
)

CfgPredicate = Callable[[str], bool]

_CFG_TEST_RE = re.compile(r"^cfg\s*\(\s*(?:all\s*\(\s*|any\s*\(\s*)?test\b")
_CFG_ENGINE_RE = re.compile(
    r"^cfg\s*\(\s*(?:all\s*\(\s*)?feature\s*=\s*\"engine\"", re.DOTALL
)


def is_test_cfg(attr: str) -> bool:
    return bool(_CFG_TEST_RE.match(attr.strip()))


def is_test_or_engine_cfg(attr: str) -> bool:
    return is_test_cfg(attr) or bool(_CFG_ENGINE_RE.match(attr.strip()))


@dataclass(frozen=True)
class Target:
    name: str
    src: str
    forbidden: frozenset[str]
    cfg_strip: CfgPredicate
    lean_lib_only: bool = False


TARGETS = (
    Target(
        name="plugged-in-transport",
        src="crates/plugged-in-transport/src",
        forbidden=frozenset({"quinn", "noq", "noq_proto", "iroh", "tokio"}),
        cfg_strip=is_test_cfg,
    ),
    Target(
        name="plugged-in-transport-iroh",
        src="crates/plugged-in-transport-iroh/src",
        forbidden=frozenset({"quinn", "noq", "noq_proto", "iroh", "tokio"}),
        cfg_strip=is_test_cfg,
    ),
    Target(
        name="plugged-in-protocol",
        src="crates/plugged-in-protocol/src",
        forbidden=frozenset(
            {"quinn", "noq", "noq_proto", "iroh", "tokio", "bytes", "rustls"}
        ),
        cfg_strip=is_test_cfg,
    ),
    Target(
        name="plugged-in-core (--no-default-features)",
        src="crates/plugged-in-core/src",
        forbidden=frozenset(
            {"quinn", "noq", "noq_proto", "iroh", "tokio", "wgpu", "winit", "rune"}
        ),
        cfg_strip=is_test_or_engine_cfg,
        lean_lib_only=True,
    ),
)


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    item: str
    offender: str

    def render(self) -> str:
        return f"{self.path}:{self.line}: public `{self.item}` exposes `{self.offender}`"


@dataclass
class ScanResult:
    files: int = 0
    items: int = 0
    violations: list[Violation] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Lexing
# --------------------------------------------------------------------------- #


def _blank(chars: list[str], start: int, end: int) -> None:
    for k in range(start, end):
        if chars[k] != "\n":
            chars[k] = " "


_RAW_STR_RE = re.compile(r"b?r(#*)\"")


def lex(text: str) -> tuple[str, str]:
    """Return (nocomment, masked), both the same length as `text`.

    `nocomment` blanks comments (incl. doc comments). `masked` additionally
    blanks string/char literal contents. Newlines are preserved in both.
    """
    n = len(text)
    nc = list(text)
    mk = list(text)
    i = 0
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = text.find("\n", i)
            j = n if j == -1 else j
            _blank(nc, i, j)
            _blank(mk, i, j)
            i = j
            continue
        if c == "/" and nxt == "*":
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            _blank(nc, i, j)
            _blank(mk, i, j)
            i = j
            continue
        prev = text[i - 1] if i else ""
        prev_ident = prev.isalnum() or prev == "_"
        raw = _RAW_STR_RE.match(text, i) if not prev_ident and c in "br" else None
        if raw:
            hashes = raw.group(1)
            body = raw.end()
            close = text.find('"' + hashes, body)
            close = n if close == -1 else close
            _blank(mk, body, close)
            i = close + 1 + len(hashes)
            continue
        if c == '"' or (c == "b" and nxt == '"' and not prev_ident):
            j = i + (2 if c == "b" else 1)
            body = j
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            _blank(mk, body, min(j, n))
            i = j + 1
            continue
        if c == "'":
            if nxt == "\\":
                j = i + 3
                while j < n and text[j] != "'":
                    j += 2 if text[j] == "\\" else 1
                _blank(mk, i + 1, min(j, n))
                i = j + 1
                continue
            if i + 2 < n and text[i + 2] == "'":
                _blank(mk, i + 1, i + 2)
                i += 3
                continue
            # lifetime / label
        i += 1
    return "".join(nc), "".join(mk)


_OPEN, _CLOSE = "([{", ")]}"


def find_matching(s: str, open_idx: int) -> int:
    """Index of the bracket closing the one at `open_idx` (or len(s))."""
    depth = 0
    for k in range(open_idx, len(s)):
        ch = s[k]
        if ch in _OPEN:
            depth += 1
        elif ch in _CLOSE:
            depth -= 1
            if depth == 0:
                return k
    return len(s)


def find_stop(s: str, i: int, stops: str, angles: bool) -> int:
    """First index >= i of a stop char at bracket depth 0, or of an unmatched closer."""
    bdepth = adepth = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if bdepth == 0 and ch in stops and (adepth == 0 or ch in ";{"):
            return i
        if ch in _OPEN:
            bdepth += 1
        elif ch in _CLOSE:
            if bdepth == 0:
                return i
            bdepth -= 1
        elif angles and bdepth == 0 and ch == "<":
            adepth += 1
        elif angles and bdepth == 0 and ch == ">" and s[i - 1] not in "-=" and adepth:
            adepth -= 1
        i += 1
    return n


def strip_cfg_items(nc: str, mk: str, predicate: CfgPredicate) -> tuple[str, str, bool]:
    """Blank items carrying a matching `#[cfg(..)]`. Returns (nc, mk, whole_file_gated)."""
    ncl, mkl = list(nc), list(mk)
    n = len(mk)
    i = 0
    while True:
        i = mk.find("#", i)
        if i == -1:
            break
        j = i + 1
        inner = j < n and mk[j] == "!"
        if inner:
            j += 1
        if j >= n or mk[j] != "[":
            i += 1
            continue
        close = find_matching(mk, j)
        attr = nc[j + 1 : close]
        if not predicate(attr):
            i = close + 1
            continue
        if inner:
            return nc, mk, True
        # Skip any further attributes, then find the end of the annotated item.
        k = close + 1
        while True:
            while k < n and mk[k].isspace():
                k += 1
            if mk.startswith("#[", k):
                k = find_matching(mk, k + 1) + 1
            else:
                break
        end = find_stop(mk, k, ";,{", angles=True)
        if end < n and mk[end] == "{":
            end = find_matching(mk, end) + 1
        elif end < n and mk[end] in ";,":
            end += 1
        _blank(ncl, i, end)
        _blank(mkl, i, end)
        nc, mk = "".join(ncl), "".join(mkl)
        i = end
    return nc, mk, False


# --------------------------------------------------------------------------- #
# `use` import resolution
# --------------------------------------------------------------------------- #

_USE_RE = re.compile(r"(?<![\w#])use\s+([^;]+);")


def _expand_use_tree(tree: str, prefix: list[str]) -> list[tuple[list[str], str]]:
    """Expand a use tree into (full_path_segments, alias) pairs. Globs are dropped."""
    tree = tree.strip()
    out: list[tuple[list[str], str]] = []
    brace = tree.find("{")
    if brace != -1:
        head = [p.strip() for p in tree[:brace].split("::") if p.strip()]
        body = tree[brace + 1 : tree.rfind("}")]
        depth, start, parts = 0, 0, []
        for k, ch in enumerate(body):
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append(body[start:k])
                start = k + 1
        parts.append(body[start:])
        for part in parts:
            if part.strip():
                out.extend(_expand_use_tree(part, prefix + head))
        return out
    alias = None
    m = re.match(r"(.*?)\s+as\s+(\w+)$", tree, re.DOTALL)
    if m:
        tree, alias = m.group(1), m.group(2)
    segs = [p.strip() for p in tree.split("::") if p.strip()]
    if not segs or segs[-1] == "*":
        return out
    full = prefix + segs
    if full[-1] == "self":
        full = full[:-1]
    if not full:
        return out
    out.append((full, alias or full[-1]))
    return out


def forbidden_imports(mk: str, forbidden: frozenset[str]) -> dict[str, str]:
    """Map local alias -> full path for `use` imports rooted in a forbidden crate."""
    aliases: dict[str, str] = {}
    for m in _USE_RE.finditer(mk):
        for segs, alias in _expand_use_tree(m.group(1).lstrip(":"), []):
            if segs[0] in forbidden and alias != "_":
                aliases[alias] = "::".join(segs)
    return aliases


# --------------------------------------------------------------------------- #
# Public signature extraction
# --------------------------------------------------------------------------- #

_PUB_RE = re.compile(r"(?<![\w#])pub\b")
_WORD_RE = re.compile(r"\s*(\"[^\"]*\"|[A-Za-z_]\w*)")
_PATH_RE = re.compile(
    r"(?<![\w:'.$])(::\s*)?([A-Za-z_]\w*)((?:::\s*[A-Za-z_]\w*)*)"
)
_FN_PREFIX = {"const", "async", "unsafe", "extern", "default", "safe"}


def _trait_signature(mk: str, start: int, open_brace: int) -> tuple[str, int]:
    close = find_matching(mk, open_brace)
    body = list(mk[open_brace + 1 : close])
    depth = 0
    for k, ch in enumerate(body):
        if ch == "{":
            depth += 1
            if depth > 1:
                body[k] = " "
        elif ch == "}":
            if depth > 1:
                body[k] = " "
            depth -= 1
        elif depth >= 1 and ch != "\n":
            body[k] = " "
    return mk[start : open_brace + 1] + "".join(body) + "}", close


def _blank_enum_variant_names(sig: str, brace: int) -> str:
    """Blank variant identifiers so a variant named like an import (e.g. `Connection`) is not a leak."""
    chars = list(sig)
    depth, expect, i = 0, False, brace
    ident = re.compile(r"[A-Za-z_]\w*")
    while i < len(sig):
        ch = sig[i]
        if depth == 1 and expect and ch == "#" and sig.startswith("[", i + 1):
            i = find_matching(sig, i + 1) + 1
            continue
        if depth == 1 and expect and not ch.isspace():
            m = ident.match(sig, i)
            if m:
                _blank(chars, m.start(), m.end())
                i = m.end()
            expect = False
            continue
        if ch in _OPEN:
            depth += 1
            expect = depth == 1
        elif ch in _CLOSE:
            depth -= 1
        elif depth == 1 and ch == ",":
            expect = True
        i += 1
    return "".join(chars)


def public_items(mk: str) -> list[tuple[int, str, str]]:
    """Return (offset, kind, signature_text) for each `pub` item in masked text."""
    items: list[tuple[int, str, str]] = []
    for m in _PUB_RE.finditer(mk):
        start = m.start()
        k = m.end()
        while k < len(mk) and mk[k].isspace():
            k += 1
        if k < len(mk) and mk[k] == "(":
            continue  # pub(crate) / pub(super) / pub(in ..): not part of the public API
        words: list[str] = []
        pos = k
        while len(words) < 6:
            wm = _WORD_RE.match(mk, pos)
            if not wm:
                break
            words.append(wm.group(1))
            pos = wm.end()
        kind = next((w for w in words if w not in _FN_PREFIX and not w.startswith('"')), "")
        if words and words[0] == "const" and len(words) > 1 and words[1] not in _FN_PREFIX | {"fn"}:
            kind = "const"
        if kind == "mod" or kind == "impl":
            continue
        if kind == "fn":
            end = find_stop(mk, k, "{;", angles=False)
        elif kind in {"struct", "union"}:
            end = find_stop(mk, k, "{(;", angles=True)
        elif kind == "enum":
            brace = find_stop(mk, k, "{;", angles=True)
            if brace < len(mk) and mk[brace] == "{":
                close = find_matching(mk, brace) + 1
                items.append((start, kind, _blank_enum_variant_names(mk[start:close], brace - start)))
                continue
            end = brace
        elif kind == "trait":
            brace = find_stop(mk, k, "{;", angles=True)
            if brace < len(mk) and mk[brace] == "{":
                sig, _ = _trait_signature(mk, start, brace)
                items.append((start, kind, sig))
                continue
            end = brace
        elif kind in {"type", "use"}:
            end = find_stop(mk, k, ";", angles=False)
        elif kind in {"const", "static"}:
            end = find_stop(mk, k, "=;", angles=True)
        else:
            kind = "field"
            end = find_stop(mk, k, ",;", angles=True)
        items.append((start, kind, mk[start:end]))
    return items


def offenders(sig: str, kind: str, forbidden: frozenset[str], aliases: dict[str, str]) -> list[str]:
    found: list[str] = []
    for pm in _PATH_RE.finditer(sig):
        first = pm.group(2)
        rest = re.sub(r"\s+", "", pm.group(3))
        tail = sig[pm.end() :].lstrip()
        is_binding = tail.startswith(":") and not tail.startswith("::")
        if first in forbidden and (rest or kind == "use"):
            found.append(first + rest)
        elif first in aliases and not is_binding:
            found.append(f"{first}{rest} (= {aliases[first]})")
    return found


def scan_source(
    text: str,
    rel_path: str,
    forbidden: frozenset[str],
    cfg_strip: CfgPredicate,
) -> tuple[int, list[Violation]]:
    nc, mk = lex(text)
    nc, mk, gated = strip_cfg_items(nc, mk, cfg_strip)
    if gated:
        return 0, []
    aliases = forbidden_imports(mk, forbidden)
    newlines = [i for i, ch in enumerate(mk) if ch == "\n"]
    violations: set[Violation] = set()
    items = public_items(mk)
    for offset, kind, sig in items:
        for offender in offenders(sig, kind, forbidden, aliases):
            # Report the line of the offending token, not the item start.
            token = offender.split(" ")[0].split("::")[0]
            rel = re.search(rf"(?<![\w:]){re.escape(token)}\b", sig)
            pos = offset + (rel.start() if rel else 0)
            line = bisect.bisect_left(newlines, pos) + 1
            violations.add(Violation(rel_path, line, kind, offender))
    return len(items), sorted(violations, key=lambda v: (v.path, v.line, v.offender))


# --------------------------------------------------------------------------- #
# File discovery
# --------------------------------------------------------------------------- #

_MOD_DECL_RE = re.compile(r"(?<![\w#])mod\s+(\w+)\s*;")


def _module_files(src: Path, name: str) -> list[Path]:
    files = []
    if (src / f"{name}.rs").is_file():
        files.append(src / f"{name}.rs")
    if (src / name).is_dir():
        files.extend(sorted((src / name).rglob("*.rs")))
    return files


def lean_core_files(src: Path, cfg_strip: CfgPredicate) -> list[Path]:
    """lib.rs plus every module declared in lib.rs that survives `cfg_strip`."""
    lib = src / "lib.rs"
    nc, mk = lex(lib.read_text(encoding="utf-8"))
    _, mk, _ = strip_cfg_items(nc, mk, cfg_strip)
    files = [lib]
    for m in _MOD_DECL_RE.finditer(mk):
        files.extend(_module_files(src, m.group(1)))
    return files


def all_crate_files(src: Path, cfg_strip: CfgPredicate) -> list[Path]:
    """All .rs files under src, minus files of `#[cfg(test)] mod x;` declarations."""
    excluded: set[Path] = set()
    for f in sorted(src.rglob("*.rs")):
        nc, mk = lex(f.read_text(encoding="utf-8"))
        before = set(_MOD_DECL_RE.findall(mk))
        _, mk_after, _ = strip_cfg_items(nc, mk, cfg_strip)
        gated = before - set(_MOD_DECL_RE.findall(mk_after))
        base = f.parent if f.name in {"lib.rs", "mod.rs", "main.rs"} else f.parent / f.stem
        for name in gated:
            excluded.update(_module_files(base, name))
    return [f for f in sorted(src.rglob("*.rs")) if f not in excluded]


def scan_target(root: Path, target: Target) -> ScanResult:
    src = root / target.src
    files = (
        lean_core_files(src, target.cfg_strip)
        if target.lean_lib_only
        else all_crate_files(src, target.cfg_strip)
    )
    result = ScanResult(files=len(files))
    for f in files:
        count, violations = scan_source(
            f.read_text(encoding="utf-8"),
            str(f.relative_to(root)),
            target.forbidden,
            target.cfg_strip,
        )
        result.items += count
        result.violations.extend(violations)
    return result


# --------------------------------------------------------------------------- #
# Cargo.toml metadata
# --------------------------------------------------------------------------- #


def check_metadata(manifest: Path, display: str) -> list[str]:
    try:
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return [f"{display}: cannot parse manifest: {exc}"]
    meta = data.get("package", {}).get("metadata", {}).get("cargo_check_external_types")
    if meta is None:
        return [f"{display}: missing [package.metadata.cargo_check_external_types]"]
    allowed = meta.get("allowed_external_types")
    if not isinstance(allowed, list) or not all(isinstance(x, str) for x in allowed):
        return [f"{display}: allowed_external_types must be a list of strings"]
    errors = []
    for entry in allowed:
        root_seg = entry.lstrip(":").split("::", 1)[0]
        if root_seg in FORBIDDEN_METADATA_PREFIXES:
            errors.append(f"{display}: forbidden crate in allowed_external_types: {entry!r}")
    return errors


# --------------------------------------------------------------------------- #
# Self-test
# --------------------------------------------------------------------------- #

T_FORBID = frozenset({"quinn", "noq", "noq_proto", "iroh", "tokio"})

SELF_TEST_LEAKS: list[tuple[str, str, int]] = [
    ("fn_return", "pub fn foo() -> quinn::Connection { todo!() }\n", 1),
    ("pub_field", "pub struct S {\n    private: u8,\n    pub field: tokio::sync::Mutex<u8>,\n}\n", 3),
    ("enum_variant", "pub enum E {\n    A(u8),\n    B(iroh::Endpoint),\n}\n", 3),
    ("pub_use", "pub use quinn::Endpoint;\n", 1),
    ("pub_use_crate", "pub use ::noq;\n", 1),
    ("imported_alias", "use quinn::{Connection as QConn, VarInt};\npub fn bar(c: &QConn) {}\n", 2),
    ("trait_method", "pub trait T {\n    fn x(&self) -> noq::Thing;\n}\n", 2),
    ("type_alias", "pub type Alias = ::tokio::task::JoinHandle<()>;\n", 1),
    (
        "multiline_async_fn",
        "pub async fn baz(\n    a: u8,\n    x: Vec<tokio::net::UdpSocket>,\n) {}\n",
        3,
    ),
    ("tuple_field", "pub struct Tup(pub quinn::VarInt);\n", 1),
    ("const_fn", "pub const fn c() -> Option<quinn::VarInt> { None }\n", 1),
    ("generic_bound", "pub fn g<T: Into<noq_proto::Frame>>(t: T) {}\n", 1),
    ("pub_const", "pub const X: Option<tokio::time::Duration> = None;\n", 1),
    ("from_attr", "pub enum Err {\n    #[error(\"x\")]\n    Q(#[from] quinn::ConnectionError),\n}\n", 3),
    ("enum_struct_variant", "use quinn::VarInt;\npub enum E {\n    A { id: VarInt },\n}\n", 3),
    (
        "after_char_literals",
        "pub fn l<'a>(x: &'a str) -> char { '\"' }\npub fn m() -> char { '\\'' }\n"
        "pub fn leak() -> tokio::sync::Notify { todo!() }\n",
        3,
    ),
]

SELF_TEST_CLEAN: list[tuple[str, str]] = [
    ("line_comment", "// pub fn foo() -> quinn::Connection\npub fn ok() {}\n"),
    ("doc_comment", "/// Returns a `quinn::Connection`.\n//! tokio::X\npub fn ok() -> u8 { 0 }\n"),
    ("block_comment", "/* pub fn x() -> tokio::X { /* nested quinn::Y */ } */\npub fn ok() {}\n"),
    (
        "cfg_test_mod",
        "#[cfg(test)]\nmod tests {\n    pub fn t() -> quinn::Connection { todo!() }\n}\npub fn ok() {}\n",
    ),
    (
        "cfg_test_item",
        "#[cfg(test)]\n#[allow(dead_code)]\npub fn t() -> tokio::X { todo!() }\npub fn ok() {}\n",
    ),
    ("private_field", "pub struct S {\n    inner: quinn::Connection,\n    pub ok: u8,\n}\n"),
    ("private_fn", "fn private() -> tokio::sync::Mutex<u8> { todo!() }\n"),
    ("restricted_vis", "pub(crate) fn pc() -> quinn::VarInt { todo!() }\npub(super) x: tokio::X,\n"),
    ("fn_body", "pub fn body() {\n    let _ = tokio::spawn(async {});\n    let _c: quinn::VarInt;\n}\n"),
    ("string_literal", "pub fn s() -> &'static str { \"quinn::Connection\" }\n"),
    ("raw_string", "pub fn s() -> &'static str { r#\"tokio::X \"quoted\"\"# }\n"),
    ("trait_default_body", "pub trait T {\n    fn d(&self) {\n        tokio::spawn(async {});\n    }\n}\n"),
    ("private_tuple_field", "pub struct Tup(quinn::VarInt);\n"),
    ("binding_name", "use tokio::sync::watch;\npub fn f(watch: bool) -> bool { watch }\n"),
    ("crate_module_path", "pub fn f() -> crate::tokio::Shim { todo!() }\n"),
    ("allowed_crates", "pub fn f(b: bytes::Bytes) -> Result<(), rustls::Error> { Ok(()) }\n"),
    (
        "enum_variant_named_like_import",
        "use quinn::Connection;\npub enum E {\n    #[error(\"c\")]\n    Connection(u8),\n    Other { x: u8 },\n}\n",
    ),
    ("cfg_all_test", "#[cfg(all(test, feature = \"x\"))]\npub fn t() -> quinn::X { todo!() }\n"),
]


def _run_self_test() -> int:
    failures: list[str] = []
    for name, src, line in SELF_TEST_LEAKS:
        _, v = scan_source(src, f"{name}.rs", T_FORBID, is_test_cfg)
        if not v:
            failures.append(f"leak not caught: {name}")
        elif v[0].line != line:
            failures.append(f"leak {name}: expected line {line}, got {v[0].render()}")
    for name, src in SELF_TEST_CLEAN:
        _, v = scan_source(src, f"{name}.rs", T_FORBID, is_test_cfg)
        if v:
            failures.append(f"false positive in {name}: " + "; ".join(x.render() for x in v))

    core_forbid = frozenset(T_FORBID | {"wgpu", "winit", "rune"})
    engine_src = '#[cfg(feature = "engine")]\npub fn e() -> tokio::X { todo!() }\npub fn ok() {}\n'
    _, v = scan_source(engine_src, "engine_gated.rs", core_forbid, is_test_or_engine_cfg)
    if v:
        failures.append("engine-gated item not stripped in core mode")
    _, v = scan_source(engine_src, "engine_gated.rs", core_forbid, is_test_cfg)
    if not v:
        failures.append("engine-gated leak not caught in non-core mode")
    _, v = scan_source("pub fn w() -> wgpu::Device { todo!() }\n", "w.rs", core_forbid, is_test_or_engine_cfg)
    if not v:
        failures.append("wgpu leak not caught in core mode")
    _, v = scan_source("#![cfg(test)]\npub fn t() -> quinn::X { todo!() }\n", "gated.rs", T_FORBID, is_test_cfg)
    if v:
        failures.append("#![cfg(test)] file not skipped")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src = root / "src"
        (src / "nested").mkdir(parents=True)
        (src / "lib.rs").write_text(
            'pub mod lean;\n#[cfg(feature = "engine")]\npub mod engine;\n#[cfg(test)]\nmod tests;\n',
            encoding="utf-8",
        )
        (src / "lean.rs").write_text("pub fn ok() -> u8 { 0 }\n", encoding="utf-8")
        (src / "engine.rs").write_text("pub fn e() -> tokio::X { todo!() }\n", encoding="utf-8")
        (src / "tests.rs").write_text("pub fn t() -> quinn::X { todo!() }\n", encoding="utf-8")
        lean = {p.name for p in lean_core_files(src, is_test_or_engine_cfg)}
        if lean != {"lib.rs", "lean.rs"}:
            failures.append(f"lean core module discovery wrong: {sorted(lean)}")
        every = {p.name for p in all_crate_files(src, is_test_cfg)}
        if "tests.rs" in every or "engine.rs" not in every:
            failures.append(f"crate file discovery wrong: {sorted(every)}")

        good = root / "good.toml"
        good.write_text(
            '[package]\nname = "x"\n[package.metadata.cargo_check_external_types]\n'
            'allowed_external_types = ["bytes::*", "rustls::*"]\n',
            encoding="utf-8",
        )
        bad = root / "bad.toml"
        bad.write_text(
            '[package]\nname = "x"\n[package.metadata.cargo_check_external_types]\n'
            'allowed_external_types = ["bytes::*", "quinn::*", "noq_proto::Frame"]\n',
            encoding="utf-8",
        )
        missing = root / "missing.toml"
        missing.write_text('[package]\nname = "x"\n', encoding="utf-8")
        broken = root / "broken.toml"
        broken.write_text("[package\n", encoding="utf-8")
        if check_metadata(good, "good.toml"):
            failures.append("clean metadata rejected")
        if len(check_metadata(bad, "bad.toml")) != 2:
            failures.append("forbidden metadata prefixes not caught")
        if not check_metadata(missing, "missing.toml"):
            failures.append("missing metadata section not caught")
        if not check_metadata(broken, "broken.toml"):
            failures.append("unparseable manifest not caught")

    total = len(SELF_TEST_LEAKS) + len(SELF_TEST_CLEAN) + 10
    if failures:
        print(f"SELF-TEST FAIL ({len(failures)} of {total} checks):")
        for f in failures:
            print(f"  - {f}")
        return 1
    print(
        f"SELF-TEST PASS: {len(SELF_TEST_LEAKS)} leak fixtures caught, "
        f"{len(SELF_TEST_CLEAN)} clean fixtures ignored, 10 discovery/metadata checks"
    )
    return 0


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #


def run_check(root: Path) -> int:
    failed = False
    print("external-types guard: manifest allowlists")
    for rel in METADATA_MANIFESTS:
        errors = check_metadata(root / rel, rel)
        if errors:
            failed = True
            for e in errors:
                print(f"  FAIL {e}")
        else:
            print(f"  PASS {rel}")

    print("external-types guard: public signatures")
    for target in TARGETS:
        if not (root / target.src).is_dir():
            failed = True
            print(f"  FAIL {target.name}: missing {target.src}")
            continue
        result = scan_target(root, target)
        forbidden = ", ".join(sorted(target.forbidden))
        if result.violations:
            failed = True
            print(f"  FAIL {target.name}: {len(result.violations)} leak(s) of [{forbidden}]")
            for v in result.violations:
                print(f"    {v.render()}")
        else:
            print(
                f"  PASS {target.name}: {result.files} files, {result.items} pub items, "
                f"0 leaks of [{forbidden}]"
            )

    print("external-types guard: " + ("FAILED" if failed else "OK"))
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--self-test", action="store_true", help="verify the scanner on synthetic fixtures")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="repository root (default: parent of scripts/)",
    )
    args = parser.parse_args()
    if args.self_test:
        return _run_self_test()
    return run_check(args.root.resolve())


if __name__ == "__main__":
    sys.exit(main())
