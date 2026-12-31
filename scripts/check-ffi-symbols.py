#!/usr/bin/env python3
"""Bidirectional C-header + JNI symbol drift guard for plugged-in FFI.

Stdlib-only, offline scanner that runs in well under a second:

1. Extracts every `plugged_in_*` function declaration from the public C header
   (`packages/apple-surface/include/plugged_in_ffi.h`) and compares it
   one-to-one with the `pub [unsafe] extern "C" fn plugged_in_*` exports in
   `crates/plugged-in-ffi/src/{apple,lib}.rs`. Rust exports must carry
   `#[unsafe(no_mangle)]` or `#[no_mangle]` and must not be gated by
   `#[cfg(test)]`; functions inside `#[cfg(test)] mod ...` blocks are ignored.
2. Extracts every `static native` / `native static` declaration from
   `PluggedInNativeBridge.java` and compares it one-to-one with the
   `Java_dev_pluggedin_surface_PluggedInNativeBridge_<jni_name>` exports in
   `crates/plugged-in-ffi/src/android.rs` (including JNI `_1` underscore
   escaping). Overloaded native methods are rejected because they would map to
   the same JNI symbol.
3. Reports drift in both directions (`in header/Java not Rust` and
   `in Rust not header/Java`) and exits non-zero.

Usage:
    python3 scripts/check-ffi-symbols.py              # check the repository
    python3 scripts/check-ffi-symbols.py --self-test  # verify the scanner
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from pathlib import Path

HEADER_REL = "packages/apple-surface/include/plugged_in_ffi.h"
APPLE_RS_REL = "crates/plugged-in-ffi/src/apple.rs"
LIB_RS_REL = "crates/plugged-in-ffi/src/lib.rs"
JAVA_REL = (
    "packages/android-surface/src/main/java/dev/pluggedin/surface/"
    "PluggedInNativeBridge.java"
)
ANDROID_RS_REL = "crates/plugged-in-ffi/src/android.rs"

JNI_PREFIX = "Java_dev_pluggedin_surface_PluggedInNativeBridge_"

NO_MANGLE_RE = re.compile(
    r"#\[\s*(?:no_mangle|unsafe\s*\(\s*no_mangle\s*\))\s*\]"
)
CFG_TEST_RE = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]")


def strip_c_like_comments_and_strings(src: str, *, rust: bool = False) -> str:
    """Blank comments and string/char literals, preserving newlines and offsets.

    Handles `//` and `/* ... */` comments, double-quoted strings with escapes,
    char literals, and (when `rust=True`) Rust raw strings (`r#"..."#`) and
    lifetimes so brace/identifier matching never misfires on literals.
    """
    out: list[str] = []
    i, n = 0, len(src)
    block_depth = 0
    raw_re = re.compile(r'(?:b|c)?r(#*)"') if rust else None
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
        if raw_re is not None and ch in ("r", "b", "c"):
            raw_m = raw_re.match(src, i)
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
        if ch == "'":
            # Rust lifetimes (`'a`, `'static`) are not char literals.
            if rust and i + 1 < n and (src[i + 1].isalpha() or src[i + 1] == "_"):
                if i + 2 < n and src[i + 2] == "'":
                    out.append("   ")
                    i += 3
                    continue
                out.append(ch)
                i += 1
                continue
            if i + 2 < n and src[i + 1] == "\\" and i + 3 < n and src[i + 3] == "'":
                out.append("    ")
                i += 4
                continue
            if i + 2 < n and src[i + 1] != "'" and src[i + 1] != "\\" and src[i + 2] == "'":
                out.append("   ")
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
            literal = src[start:i]
            # Preserve ABI markers used by export matchers; blank all other literals.
            if literal in ('"C"', '"system"'):
                out.append(literal)
            else:
                out.append("".join("\n" if c == "\n" else " " for c in literal))
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def extract_header_functions(src: str) -> set[str]:
    """Extract `plugged_in_*` function declarations from the C header.

    Complete declarations are accumulated up to `;` so prototypes split across
    lines are parsed, and preprocessor lines are ignored.
    """
    clean = strip_c_like_comments_and_strings(src)
    lines = [
        "" if line.lstrip().startswith("#") else line
        for line in clean.splitlines()
    ]
    body = "\n".join(lines)
    names: set[str] = set()
    for stmt in body.split(";"):
        stmt = stmt.strip()
        if not stmt or stmt.startswith("typedef"):
            continue
        for m in re.finditer(r"\b(plugged_in_[a-z0-9_]+)\s*\(", stmt):
            names.add(m.group(1))
    return names


def _skip_attribute(text: str, pos: int) -> int | None:
    """Given `pos` at `#[`, return the index just past the matching `]`."""
    if not text.startswith("#[", pos):
        return None
    depth = 0
    i = pos + 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _matching_brace(text: str, open_pos: int) -> int | None:
    """Return the index of the `}` matching the `{` at `open_pos`."""
    depth = 0
    for i in range(open_pos, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return None


def _cfg_test_mod_spans(clean: str) -> list[tuple[int, int]]:
    """Spans of `#[cfg(test)] mod ... { ... }` blocks in comment-stripped Rust."""
    spans: list[tuple[int, int]] = []
    for m in CFG_TEST_RE.finditer(clean):
        pos = m.end()
        while True:
            while pos < len(clean) and clean[pos].isspace():
                pos += 1
            if clean.startswith("#[", pos):
                end = _skip_attribute(clean, pos)
                if end is None:
                    break
                pos = end
                continue
            break
        mod_m = re.match(
            r"(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{",
            clean[pos:],
        )
        if mod_m:
            brace_open = pos + mod_m.end() - 1
            brace_close = _matching_brace(clean, brace_open)
            if brace_close is not None:
                spans.append((m.start(), brace_close + 1))
    return spans


def _preceding_attributes(clean: str, fn_pos: int) -> list[str]:
    """Collect attributes immediately attached before the item at `fn_pos`."""
    attrs: list[str] = []
    i = fn_pos
    while True:
        j = i
        while j > 0 and clean[j - 1].isspace():
            j -= 1
        if j == 0 or clean[j - 1] != "]":
            break
        depth = 0
        k = j - 1
        while k >= 0:
            ch = clean[k]
            if ch == "]":
                depth += 1
            elif ch == "[":
                depth -= 1
                if depth == 0:
                    break
            k -= 1
        if k <= 0 or clean[k - 1] != "#":
            break
        attrs.append(clean[k - 1 : j])
        i = k - 1
    return attrs


def extract_rust_exports(
    src: str, prefix: str = "plugged_in_", *, label: str = "Rust"
) -> tuple[set[str], list[str]]:
    """Extract no-mangle `pub [unsafe] extern "C"|"system" fn <prefix>*` exports.

    Returns `(symbols, errors)`. Exports missing a no-mangle attribute or gated
    by `#[cfg(test)]` are reported as errors and excluded from `symbols`.
    """
    clean = strip_c_like_comments_and_strings(src, rust=True)
    test_spans = _cfg_test_mod_spans(clean)
    pattern = (
        r'\bpub\s+(?:unsafe\s+)?extern\s+"(?:C|system)"\s+fn\s+'
        rf"({re.escape(prefix)}[A-Za-z0-9_]+)\s*\("
    )
    symbols: set[str] = set()
    errors: list[str] = []
    for m in re.finditer(pattern, clean):
        if any(start <= m.start() < end for start, end in test_spans):
            continue
        name = m.group(1)
        attrs = _preceding_attributes(clean, m.start())
        if any(CFG_TEST_RE.fullmatch(attr.strip()) for attr in attrs):
            errors.append(
                f"{label}: export {name} is gated by #[cfg(test)] and cannot satisfy an FFI declaration"
            )
            continue
        if not any(NO_MANGLE_RE.fullmatch(attr.strip()) for attr in attrs):
            errors.append(
                f"{label}: export {name} is missing #[unsafe(no_mangle)] or #[no_mangle]"
            )
            continue
        symbols.add(name)
    return symbols, errors


def extract_jni_exports(src: str) -> tuple[set[str], list[str]]:
    """Extract JNI bridge function names (suffix after the class prefix)."""
    symbols, errors = extract_rust_exports(src, prefix=JNI_PREFIX, label="android.rs")
    return {m[len(JNI_PREFIX) :] for m in symbols}, errors


def _java_class_spans(clean: str) -> list[tuple[int, int, str]]:
    """Return `(start, end, class_name)` spans for Java type declarations."""
    spans: list[tuple[int, int, str]] = []
    for m in re.finditer(r"\b(?:class|interface|enum)\s+([A-Za-z_][A-Za-z0-9_]*)", clean):
        brace = clean.find("{", m.end())
        if brace == -1 or ";" in clean[m.end() : brace]:
            continue
        end = _matching_brace(clean, brace)
        if end is not None:
            spans.append((m.start(), end, m.group(1)))
    return spans


def extract_java_native_methods(src: str) -> tuple[set[str], list[str]]:
    """Extract `static native` / `native static` method declarations from Java.

    Returns `(method_names, errors)`. Overloaded native methods (same class and
    method name declared more than once) are reported as errors.
    """
    clean = strip_c_like_comments_and_strings(src)
    class_spans = _java_class_spans(clean)
    pattern = (
        r"\b(?:public|private|protected)?\s*(?:final\s+)?"
        r"(?:static\s+native|native\s+static)\s+"
        r"[\w.$<>\[\]]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("
    )
    counts: dict[tuple[str, str], int] = {}
    for m in re.finditer(pattern, clean):
        name = m.group(1)
        owners = [
            (end - start, cls)
            for start, end, cls in class_spans
            if start <= m.start() <= end
        ]
        cls = min(owners)[1] if owners else "<unknown>"
        key = (cls, name)
        counts[key] = counts.get(key, 0) + 1
    errors: list[str] = []
    for (cls, name), count in sorted(counts.items()):
        if count > 1:
            errors.append(
                f"PluggedInNativeBridge.java has {count} overloaded native declarations for {cls}.{name}; JNI symbol names would collide"
            )
    return {name for _, name in counts}, errors


def jni_mangle(name: str) -> str:
    """Encode a Java identifier into the JNI symbol suffix (`_` -> `_1`)."""
    return name.replace("_", "_1")


def compare_symbols(
    source_label: str,
    source_symbols: set[str],
    rust_symbols: set[str],
) -> list[str]:
    """Return both-direction drift messages between source and Rust exports."""
    errors: list[str] = []
    missing_in_rust = sorted(source_symbols - rust_symbols)
    extra_in_rust = sorted(rust_symbols - source_symbols)
    for name in missing_in_rust:
        errors.append(f"{source_label} has {name} but Rust is missing export")
    for name in extra_in_rust:
        errors.append(f"Rust exports {name} but {source_label} has no declaration")
    return errors


def check_paths(
    header_path: Path,
    apple_rs_path: Path,
    lib_rs_path: Path,
    java_path: Path,
    android_rs_path: Path,
) -> list[str]:
    """Run all FFI symbol parity checks against the given fixture paths."""
    errors: list[str] = []
    for label, path in (
        ("C header", header_path),
        ("apple.rs", apple_rs_path),
        ("lib.rs", lib_rs_path),
        ("PluggedInNativeBridge.java", java_path),
        ("android.rs", android_rs_path),
    ):
        if not path.is_file():
            errors.append(f"missing {label}: {path}")
    if errors:
        return errors

    header_syms = extract_header_functions(header_path.read_text(encoding="utf-8"))
    rust_apple, apple_errors = extract_rust_exports(
        apple_rs_path.read_text(encoding="utf-8"), label="apple.rs"
    )
    rust_lib, lib_errors = extract_rust_exports(
        lib_rs_path.read_text(encoding="utf-8"), label="lib.rs"
    )
    errors.extend(apple_errors)
    errors.extend(lib_errors)
    rust_c = rust_apple | rust_lib
    if not header_syms:
        errors.append(f"no plugged_in_* declarations found in {header_path}")
    if not rust_c:
        errors.append("no plugged_in_* Rust exports found in apple.rs/lib.rs")
    errors.extend(compare_symbols("C header", header_syms, rust_c))

    java_syms, java_errors = extract_java_native_methods(
        java_path.read_text(encoding="utf-8")
    )
    jni_rust, jni_errors = extract_jni_exports(
        android_rs_path.read_text(encoding="utf-8")
    )
    errors.extend(java_errors)
    errors.extend(jni_errors)
    expected_jni = {jni_mangle(name) for name in java_syms}
    if not java_syms:
        errors.append(f"no static native declarations found in {java_path}")
    if not jni_rust:
        errors.append(f"no JNI exports found in {android_rs_path}")
    errors.extend(compare_symbols("PluggedInNativeBridge.java", expected_jni, jni_rust))
    return errors


def _run_self_test() -> int:
    no_mangle = "#[unsafe(no_mangle)]\n"
    header_ok = (
        "void *plugged_in_ios_start_viewer(void *handle);\n"
        "void plugged_in_ios_stop_viewer(void *handle);\n"
        "typedef void (*plugged_in_ios_frame_cb)(void *ctx);\n"
        "/* void plugged_in_ios_commented_out(void *handle); */\n"
    )
    apple_ok = (
        no_mangle
        + 'pub unsafe extern "C" fn plugged_in_ios_start_viewer(h: *mut c_void) -> *mut c_void { h }\n'
        + no_mangle
        + 'pub unsafe extern "C" fn plugged_in_ios_stop_viewer(h: *mut c_void) {}\n'
        '// pub unsafe extern "C" fn plugged_in_ios_commented_out() {}\n'
        "#[cfg(test)]\n"
        "mod tests {\n"
        '    pub unsafe extern "C" fn plugged_in_ios_test_only_helper() {}\n'
        "}\n"
    )
    lib_ok = "// no C exports in lib.rs\n"
    java_ok = (
        "public final class PluggedInNativeBridge {\n"
        "    public static native boolean supportsTextCommit(long handle);\n"
        "    private static native long nativePreparePinnedViewer();\n"
        "    public static native void viewportSetDisplayGeometry(long vp);\n"
        "}\n"
    )
    android_ok = (
        no_mangle
        + 'pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_supportsTextCommit(env: *mut JNIEnv, c: JClass, h: JLong) -> JBoolean { 0 }\n'
        + no_mangle
        + 'pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativePreparePinnedViewer(env: *mut JNIEnv, c: JClass) -> JLong { 0 }\n'
        + no_mangle
        + 'pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_viewportSetDisplayGeometry(env: *mut JNIEnv, c: JClass, vp: JLong) {}\n'
    )

    def write_fixture(root: Path, *, header: str, apple: str, lib: str, java: str, android: str) -> tuple[Path, ...]:
        paths = tuple(
            root / rel
            for rel in ("header.h", "apple.rs", "lib.rs", "Bridge.java", "android.rs")
        )
        for path, text in zip(paths, (header, apple, lib, java, android)):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return paths  # type: ignore[return-value]

    failures: list[str] = []
    cases = 0
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # (d) Matching fixture must pass (including cfg(test) mod ignored and split header).
        cases += 1
        paths = write_fixture(
            root / "match", header=header_ok, apple=apple_ok, lib=lib_ok, java=java_ok, android=android_ok
        )
        errs = check_paths(*paths)
        if errs:
            failures.append("matching fixture rejected: " + "; ".join(errs))

        # (a) Missing Rust export: header declares a function apple.rs no longer exports.
        cases += 1
        paths = write_fixture(
            root / "missing_rust",
            header=header_ok + "void plugged_in_ios_extra(void *handle);\n",
            apple=apple_ok,
            lib=lib_ok,
            java=java_ok,
            android=android_ok,
        )
        errs = check_paths(*paths)
        if not any(
            "C header has plugged_in_ios_extra but Rust is missing export" in e
            for e in errs
        ):
            failures.append(f"missing Rust export not caught loudly: {errs}")

        # (b) Extra Rust export: apple.rs exports a function absent from the header.
        cases += 1
        paths = write_fixture(
            root / "extra_rust",
            header=header_ok,
            apple=apple_ok
            + no_mangle
            + 'pub unsafe extern "C" fn plugged_in_ios_orphan(h: *mut c_void) {}\n',
            lib=lib_ok,
            java=java_ok,
            android=android_ok,
        )
        errs = check_paths(*paths)
        if not any(
            "Rust exports plugged_in_ios_orphan but C header has no declaration" in e
            for e in errs
        ):
            failures.append(f"extra Rust export not caught loudly: {errs}")

        # (c) Missing JNI export: Java declares a native method absent from android.rs.
        cases += 1
        paths = write_fixture(
            root / "missing_jni",
            header=header_ok,
            apple=apple_ok,
            lib=lib_ok,
            java=java_ok.replace(
                "}\n", "    public static native void orphanNative(long handle);\n}\n"
            ),
            android=android_ok,
        )
        errs = check_paths(*paths)
        if not any(
            "PluggedInNativeBridge.java has orphanNative but Rust is missing export" in e
            for e in errs
        ):
            failures.append(f"missing JNI export not caught loudly: {errs}")

        # Extra JNI export direction: android.rs exports a function absent from Java.
        cases += 1
        paths = write_fixture(
            root / "extra_jni",
            header=header_ok,
            apple=apple_ok,
            lib=lib_ok,
            java=java_ok,
            android=android_ok
            + no_mangle
            + 'pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_orphanExport(env: *mut JNIEnv) {}\n',
        )
        errs = check_paths(*paths)
        if not any(
            "Rust exports orphanExport but PluggedInNativeBridge.java has no declaration" in e
            for e in errs
        ):
            failures.append(f"extra JNI export not caught loudly: {errs}")

        # Missing #[unsafe(no_mangle)] on an export must fail loudly.
        cases += 1
        paths = write_fixture(
            root / "missing_no_mangle",
            header=header_ok,
            apple=apple_ok.replace(no_mangle, "", 1),
            lib=lib_ok,
            java=java_ok,
            android=android_ok,
        )
        errs = check_paths(*paths)
        if not any(
            "missing #[unsafe(no_mangle)]" in e and "plugged_in_ios_start_viewer" in e
            for e in errs
        ):
            failures.append(f"missing no_mangle not caught loudly: {errs}")

        # #[cfg(test)] directly on an export must fail loudly.
        cases += 1
        paths = write_fixture(
            root / "cfg_test_export",
            header=header_ok + "void plugged_in_ios_test_only(void *handle);\n",
            apple=apple_ok
            + "#[cfg(test)]\n"
            + no_mangle
            + 'pub unsafe extern "C" fn plugged_in_ios_test_only() {}\n',
            lib=lib_ok,
            java=java_ok,
            android=android_ok,
        )
        errs = check_paths(*paths)
        if not any(
            "cfg(test)" in e and "plugged_in_ios_test_only" in e for e in errs
        ):
            failures.append(f"cfg(test) export not caught loudly: {errs}")

        # Split-line C header prototype must pass.
        cases += 1
        split_header = (
            "void *plugged_in_ios_start_viewer(\n"
            "    void *handle,\n"
            "    uint16_t listen_port\n"
            ");\n"
        )
        split_apple = (
            no_mangle
            + 'pub unsafe extern "C" fn plugged_in_ios_start_viewer(h: *mut c_void) -> *mut c_void { h }\n'
        )
        paths = write_fixture(
            root / "split_header",
            header=split_header,
            apple=split_apple,
            lib=lib_ok,
            java=java_ok,
            android=android_ok,
        )
        errs = check_paths(*paths)
        if errs:
            failures.append(f"split-line C header rejected: {errs}")

        # `native static` Java declaration must pass.
        cases += 1
        native_static_java = (
            "public final class PluggedInNativeBridge {\n"
            "    public native static boolean supportsTextCommit(long handle);\n"
            "    private native static long nativePreparePinnedViewer();\n"
            "    public native static void viewportSetDisplayGeometry(long vp);\n"
            "}\n"
        )
        paths = write_fixture(
            root / "native_static_java",
            header=header_ok,
            apple=apple_ok,
            lib=lib_ok,
            java=native_static_java,
            android=android_ok,
        )
        errs = check_paths(*paths)
        if errs:
            failures.append(f"native static Java declaration rejected: {errs}")

        # Overloaded Java native method must fail loudly.
        cases += 1
        overloaded_java = (
            "public final class PluggedInNativeBridge {\n"
            "    public static native boolean supportsTextCommit(long handle);\n"
            "    private static native long nativePreparePinnedViewer();\n"
            "    public static native void viewportSetDisplayGeometry(long vp);\n"
            "    public static native void overloadedNative(long handle);\n"
            "    public static native void overloadedNative(int value);\n"
            "}\n"
        )
        paths = write_fixture(
            root / "overloaded_java",
            header=header_ok,
            apple=apple_ok,
            lib=lib_ok,
            java=overloaded_java,
            android=android_ok
            + no_mangle
            + 'pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_overloadedNative(env: *mut JNIEnv) {}\n',
        )
        errs = check_paths(*paths)
        if not any("overloaded" in e and "overloadedNative" in e for e in errs):
            failures.append(f"overloaded Java native method not caught loudly: {errs}")

    if failures:
        print(f"SELF-TEST FAIL ({len(failures)} of {cases} checks):")
        for f in failures:
            print(f"  - {f}")
        return 1
    print(
        f"SELF-TEST PASS: {cases} fixtures verified "
        "(matching passes; drift, missing no_mangle, cfg(test) exports, "
        "split-line headers, native static, and overloads checked)"
    )
    return 0


def run_check(root: Path) -> int:
    errors = check_paths(
        root / HEADER_REL,
        root / APPLE_RS_REL,
        root / LIB_RS_REL,
        root / JAVA_REL,
        root / ANDROID_RS_REL,
    )
    if errors:
        print(f"FFI symbol guard: FAIL ({len(errors)} drift error(s))")
        for e in errors:
            print(f"  FAIL {e}")
        return 1
    header_syms = extract_header_functions((root / HEADER_REL).read_text(encoding="utf-8"))
    java_syms, _ = extract_java_native_methods(
        (root / JAVA_REL).read_text(encoding="utf-8")
    )
    print(
        f"FFI symbol guard: OK ({len(header_syms)} C header symbols match apple/lib.rs; "
        f"{len(java_syms)} Java native methods match android.rs)"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--self-test", action="store_true", help="verify the scanner on synthetic fixtures"
    )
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
