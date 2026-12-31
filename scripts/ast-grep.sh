#!/usr/bin/env bash
# ast-grep structural guard: rule self-tests, then a scan of every tracked Rust file with
# unused suppressions promoted to errors. Skipped with a warning locally when ast-grep is
# absent; a hard failure whenever CI is set, so a gate can never silently disappear.
set -euo pipefail

MIN_VERSION="0.51.1"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$ROOT"

if ! command -v ast-grep >/dev/null 2>&1; then
    if [[ "${CI:-}" == "1" || "${CI:-}" == "true" || "${GITHUB_ACTIONS:-}" == "true" ]]; then
        echo "FAIL: ast-grep >= $MIN_VERSION is required when CI is set" >&2
        exit 1
    fi
    echo "    (skip: ast-grep not installed; install with 'brew install ast-grep' or 'npm install -g @ast-grep/cli@$MIN_VERSION')" >&2
    exit 0
fi

raw_version="$(ast-grep --version)"
version="$(printf '%s\n' "$raw_version" | awk '{print $2}')"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "FAIL: could not parse ast-grep version from '$raw_version'" >&2
    exit 1
fi

version_ge() {
    local actual="$1" min="$2"
    local a1 a2 a3 m1 m2 m3
    IFS=. read -r a1 a2 a3 <<<"$actual"
    IFS=. read -r m1 m2 m3 <<<"$min"
    (( a1 > m1 )) && return 0
    (( a1 < m1 )) && return 1
    (( a2 > m2 )) && return 0
    (( a2 < m2 )) && return 1
    (( a3 >= m3 ))
}

if ! version_ge "$version" "$MIN_VERSION"; then
    echo "FAIL: ast-grep $version is older than required minimum $MIN_VERSION" >&2
    exit 1
fi

ast-grep test --skip-snapshot-tests

file_list="$(mktemp)"
trap 'rm -f "$file_list"' EXIT

rs_files=()
if git -c core.fsmonitor=false rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git -c core.fsmonitor=false ls-files -z --cached --others --exclude-standard -- '*.rs' >"$file_list"
    while IFS= read -r -d '' file; do
        [[ -f "$file" ]] && rs_files+=("$file")
    done <"$file_list"
else
    find . -path './target' -prune -o -name '*.rs' -type f -print0 >"$file_list"
    while IFS= read -r -d '' file; do
        rs_files+=("$file")
    done <"$file_list"
fi

if (( ${#rs_files[@]} == 0 )); then
    echo "FAIL: ast-grep found no Rust files to scan (wrong working directory?)" >&2
    exit 1
fi

ast-grep scan --error=unused-suppression "${rs_files[@]}"
echo "    OK: ast-grep rules pass (${#rs_files[@]} Rust files, 0 errors, 0 unused suppressions)"
