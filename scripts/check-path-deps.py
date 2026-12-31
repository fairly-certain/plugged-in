#!/usr/bin/env python3
"""Reject Cargo path dependencies that resolve outside this checkout.

A `path = "../../elsewhere"` dependency silently couples the workspace to a sibling
checkout, so CI passes on one machine and fails on a clean clone. `--self-test` plants a
manifest with an escaping path dep and one with a local `file://` git source and proves
both are rejected, so the guard cannot rot into a no-op.
"""

import argparse
import sys
import tempfile
import tomllib
from pathlib import Path

SKIP_TOP_LEVEL = {".git", "target", ".ruff_cache"}


def walk(table):
    for name, value in table.items():
        if name == "path" and isinstance(value, str):
            yield ("path", value)
        if name == "git" and isinstance(value, str) and value.startswith("file://"):
            yield ("git", value)
        if isinstance(value, dict):
            yield from walk(value)


def check(root: Path) -> list[str]:
    root = root.resolve()
    failures: list[str] = []
    for manifest in sorted(root.rglob("Cargo.toml")):
        rel = manifest.relative_to(root)
        if rel.parts[0] in SKIP_TOP_LEVEL:
            continue
        try:
            with manifest.open("rb") as file:
                data = tomllib.load(file)
        except (OSError, tomllib.TOMLDecodeError) as err:
            failures.append(f"{rel}: unreadable manifest: {err}")
            continue
        for kind, value in walk(data):
            if kind == "git":
                failures.append(f"{rel}: {value} uses local file:// git source")
                continue
            resolved = (manifest.parent / value).resolve()
            if not resolved.is_relative_to(root):
                failures.append(f"{rel}: {value} leaves the checkout ({resolved})")
            elif not resolved.is_dir():
                failures.append(f"{rel}: {value} does not exist ({resolved})")
    return failures


def self_test() -> None:
    """Prove the checker fails on planted escapes and passes on an in-repo path dep."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "member").mkdir()
        (root / "member" / "Cargo.toml").write_text(
            '[package]\nname = "member"\nversion = "0.0.0"\n', encoding="utf-8"
        )
        (root / "good").mkdir()
        (root / "good" / "Cargo.toml").write_text(
            '[package]\nname = "good"\nversion = "0.0.0"\n'
            '[dependencies]\nmember = { path = "../member" }\n',
            encoding="utf-8",
        )
        if check(root):
            sys.exit(f"self-test failed: in-repo path dep rejected: {check(root)}")

        (root / "bad").mkdir()
        (root / "bad" / "Cargo.toml").write_text(
            '[package]\nname = "bad"\nversion = "0.0.0"\n'
            '[dependencies]\noutside = { path = "../../outside" }\n',
            encoding="utf-8",
        )
        failures = check(root)
        if not any("leaves the checkout" in f and "bad/Cargo.toml" in f for f in failures):
            sys.exit(f"self-test failed: planted outside-repo path dep was accepted: {failures}")
        (root / "bad" / "Cargo.toml").unlink()

        (root / "badgit").mkdir()
        (root / "badgit" / "Cargo.toml").write_text(
            '[package]\nname = "badgit"\nversion = "0.0.0"\n'
            '[dependencies]\nsibling = { git = "file:///tmp/sibling" }\n',
            encoding="utf-8",
        )
        failures = check(root)
        if not any("file:// git source" in f and "badgit/Cargo.toml" in f for f in failures):
            sys.exit(f"self-test failed: planted file:// git dep was accepted: {failures}")

    print("self-test: planted outside-repo path dep and file:// git dep both rejected")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="prove the checker rejects planted escapes before running the real check",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="checkout root to scan (default: repository root)",
    )
    args = parser.parse_args()

    if args.self_test:
        self_test()

    failures = check(args.root)
    if failures:
        sys.exit("\n".join(failures))
    print(f"path deps: all Cargo.toml path deps stay inside {args.root.resolve()}")


if __name__ == "__main__":
    main()
