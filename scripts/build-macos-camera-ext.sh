#!/usr/bin/env bash
# Build and sign dev.fairlycertain.plugged-in-agent.camera-extension.systemextension
# (macOS CoreMediaIO CMIOExtension virtual camera). Never writes directly into
# /Library/SystemExtensions or /System/Library/SystemExtensions.
#
# Usage:
#   scripts/build-macos-camera-ext.sh [--out <path>] [--team-id <TEAM_ID>]

set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "build-macos-camera-ext.sh only runs on macOS." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
EXT_SRC_DIR="$REPO_DIR/drivers/macos-camera-ext"

BUNDLE_ID="dev.fairlycertain.plugged-in-agent.camera-extension"
EXPECTED_BASENAME="${BUNDLE_ID}.systemextension"
OUT_BUNDLE="${OUT_BUNDLE:-$REPO_DIR/target/macos-camera-ext/${EXPECTED_BASENAME}}"
CODESIGN_IDENTITY="${CODESIGN_IDENTITY:-}"
TEAM_ID="${TEAM_ID:-}"
ADHOC_PLACEHOLDER_TEAM_ID="0000000000"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      if [[ $# -lt 2 ]]; then
        echo "Error: --out requires a path argument." >&2
        exit 2
      fi
      OUT_BUNDLE="$2"
      shift 2
      ;;
    --team-id)
      if [[ $# -lt 2 ]]; then
        echo "Error: --team-id requires a Team ID argument." >&2
        exit 2
      fi
      TEAM_ID="$2"
      shift 2
      ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

check_not_protected_dir() {
  local target="$1"
  local label="$2"
  if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 is required for filesystem protected-directory verification." >&2
    exit 2
  fi
  if ! python3 - "$target" "/Library/SystemExtensions" "/System/Library/SystemExtensions" <<'PY'
import os
import sys

target = sys.argv[1]
protected_paths = sys.argv[2:]

def deepest_existing_ancestor(path):
    cur = os.path.realpath(os.path.abspath(path))
    while True:
        try:
            st = os.stat(cur)
            return st.st_dev, st.st_ino, cur
        except FileNotFoundError:
            parent = os.path.dirname(cur)
            if parent == cur:
                raise
            cur = parent

target_real = os.path.realpath(os.path.abspath(target))
_, _, target_anc = deepest_existing_ancestor(target)

for prot in protected_paths:
    if not os.path.exists(prot):
        continue
    prot_real = os.path.realpath(os.path.abspath(prot))
    prot_stat = os.stat(prot_real)
    prot_id = (prot_stat.st_dev, prot_stat.st_ino)

    # Walk every existing ancestor comparing filesystem (st_dev, st_ino) identity
    # so symlinks, firmlinks, bind mounts, and nested paths are all caught.
    cur = target_anc
    while True:
        try:
            st = os.stat(cur)
            if (st.st_dev, st.st_ino) == prot_id:
                sys.stderr.write(
                    f"protected directory match by (dev, ino): {prot} (dev={prot_id[0]}, ino={prot_id[1]})\n"
                )
                sys.exit(1)
        except FileNotFoundError:
            pass
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent

    if target_real == prot_real or target_real.startswith(prot_real + os.sep):
        sys.stderr.write(f"protected directory match by realpath: {prot_real}\n")
        sys.exit(1)
PY
  then
    echo "Error: ${label} must not point inside /Library/SystemExtensions or /System/Library/SystemExtensions (embed inside Plugged-In Agent.app instead): $target" >&2
    exit 2
  fi
}

verify_existing_bundle_id() {
  local target="$1"
  local label="$2"
  if [[ ! -e "$target" && ! -L "$target" ]]; then
    return 0
  fi
  if [[ -L "$target" || ! -d "$target" ]]; then
    echo "Error: refusing to overwrite ${label} (not a bundle directory): $target" >&2
    exit 2
  fi
  local contents_dir="$target/Contents"
  local plist="$contents_dir/Info.plist"
  local existing_id=""
  if [[ -d "$contents_dir" && ! -L "$contents_dir" && -f "$plist" && ! -L "$plist" ]]; then
    if command -v python3 >/dev/null 2>&1; then
      existing_id="$(python3 -c 'import plistlib, sys
with open(sys.argv[1], "rb") as f:
    val = plistlib.load(f).get("CFBundleIdentifier", "")
if isinstance(val, str):
    sys.stdout.write(val)
' "$plist" 2>/dev/null || true)"
    elif [[ -x /usr/libexec/PlistBuddy ]]; then
      existing_id="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$plist" 2>/dev/null || true)"
    fi
  fi
  if [[ "$existing_id" != "$BUNDLE_ID" ]]; then
    echo "Error: refusing to overwrite existing ${label} whose CFBundleIdentifier ('$existing_id') != '$BUNDLE_ID': $target" >&2
    exit 2
  fi
}

validate_out_bundle() {
  local raw="$1"
  if [[ -z "$raw" ]]; then
    echo "Error: --out path must not be empty." >&2
    exit 2
  fi
  if [[ "$raw" == "/" || "$raw" == "$HOME" || "$raw" == "$HOME/" ]]; then
    echo "Error: refusing unsafe --out path: $raw" >&2
    exit 2
  fi
  local normalized="${raw%/}"
  if [[ -z "$normalized" ]]; then
    echo "Error: refusing unsafe --out path: $raw" >&2
    exit 2
  fi
  if [[ "$normalized" == ".." || "$normalized" == ../* || "$normalized" == */.. || "$normalized" == */../* ]]; then
    echo "Error: --out path must not contain '..' components: $raw" >&2
    exit 2
  fi
  if [[ -L "$normalized" ]]; then
    echo "Error: --out must not be a symlink: $raw" >&2
    exit 2
  fi
  local base
  base="$(basename "$normalized")"
  if [[ "$base" != "$EXPECTED_BASENAME" ]]; then
    echo "Error: --out basename must be ${EXPECTED_BASENAME} (got '$base'): $raw" >&2
    exit 2
  fi
  check_not_protected_dir "$normalized" "--out"
  verify_existing_bundle_id "$normalized" "--out"
  OUT_BUNDLE="$normalized"
}

validate_out_bundle "$OUT_BUNDLE"

detect_codesign_identity() {
  local identities pattern found
  identities="$(security find-identity -v -p codesigning 2>/dev/null || true)"
  for pattern in "Fairly Certain Dev" "Apple Development:" "Developer ID Application:"; do
    found="$(printf '%s\n' "$identities" | sed -n "s/.*\"\\([^\"]*${pattern}[^\"]*\\)\".*/\\1/p" | head -n 1)"
    if [[ -n "$found" ]]; then
      printf '%s\n' "$found"
      return 0
    fi
  done
  printf '%s\n' "-"
}

extract_team_id_from_identity() {
  local identity="$1"
  local cert_pem subject
  cert_pem="$(security find-certificate -c "$identity" -p 2>/dev/null || true)"
  if [[ -z "$cert_pem" ]]; then
    return 0
  fi
  subject="$(printf '%s\n' "$cert_pem" | openssl x509 -noout -subject -nameopt RFC2253 2>/dev/null || true)"
  printf '%s\n' "$subject" | sed -n 's/.*OU=\([A-Z0-9]\{10\}\).*/\1/p' | head -n 1
}

if [[ -z "$CODESIGN_IDENTITY" ]]; then
  CODESIGN_IDENTITY="$(detect_codesign_identity)"
fi

if [[ -z "$TEAM_ID" ]]; then
  if [[ "$CODESIGN_IDENTITY" != "-" ]]; then
    TEAM_ID="$(extract_team_id_from_identity "$CODESIGN_IDENTITY")"
    if [[ -z "$TEAM_ID" ]]; then
      echo "Error: could not extract 10-character Team ID (OU) from signing identity '$CODESIGN_IDENTITY'; pass --team-id <TEAM_ID>." >&2
      exit 2
    fi
  else
    TEAM_ID="$ADHOC_PLACEHOLDER_TEAM_ID"
    echo "WARNING: Ad-hoc compile-only build using placeholder Team ID '${TEAM_ID}' (cannot activate under _cmiodalassistants without a real Team ID and provisioning profile)." >&2
  fi
fi

if [[ ! "$TEAM_ID" =~ ^[A-Z0-9]{10}$ ]]; then
  echo "Error: Team ID must be 10 uppercase alphanumeric characters (got '$TEAM_ID')." >&2
  exit 2
fi
TEAM_PREFIX="${TEAM_ID}."

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/plugged-in-cam-ext.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

ARCH="$(uname -m)"
SDK_PATH="$(xcrun --show-sdk-path)"
echo "Building ${EXPECTED_BASENAME} (${ARCH}, SDK: ${SDK_PATH}, Team ID: ${TEAM_ID})..."

STAGE_BUNDLE="$TMP_DIR/${EXPECTED_BASENAME}"
STAGE_ENTITLEMENTS="$TMP_DIR/PluggedInCamera.entitlements"
mkdir -p "$STAGE_BUNDLE/Contents/MacOS"

swiftc \
  -parse-as-library \
  -O \
  -warnings-as-errors \
  -target "${ARCH}-apple-macos13.0" \
  -sdk "$SDK_PATH" \
  -framework CoreMediaIO \
  -framework CoreMedia \
  -framework CoreVideo \
  -framework Foundation \
  -framework Security \
  "$EXT_SRC_DIR/PluggedInCameraExtension.swift" \
  -o "$STAGE_BUNDLE/Contents/MacOS/PluggedInCameraExtension"

render_plist_with_team_prefix() {
  local src="$1"
  local dst="$2"
  local prefix="$3"
  local label="$4"
  python3 - "$src" "$dst" "$prefix" "$label" <<'PY'
import plistlib
import sys

src, dst, prefix, label = sys.argv[1:5]
with open(src, "r", encoding="utf-8") as f:
    raw = f.read()

rendered = raw.replace("$(TeamIdentifierPrefix)", prefix)
if "$(" in rendered:
    sys.stderr.write(f"Error: unexpanded placeholder '$(' remains in staged {label}\n")
    sys.exit(2)

# Validate rendered XML parses cleanly as a property list.
plistlib.loads(rendered.encode("utf-8"))

with open(dst, "w", encoding="utf-8") as f:
    f.write(rendered)
PY
}

render_plist_with_team_prefix \
  "$EXT_SRC_DIR/Info.plist" \
  "$STAGE_BUNDLE/Contents/Info.plist" \
  "$TEAM_PREFIX" \
  "Info.plist"

render_plist_with_team_prefix \
  "$EXT_SRC_DIR/PluggedInCamera.entitlements" \
  "$STAGE_ENTITLEMENTS" \
  "$TEAM_PREFIX" \
  "PluggedInCamera.entitlements"

# Double-check staged entitlements explicitly carry app-sandbox and application-groups.
python3 - "$STAGE_ENTITLEMENTS" "${TEAM_PREFIX}dev.fairlycertain.plugged-in-agent" <<'PY'
import plistlib
import sys

path, expected_group = sys.argv[1:3]
with open(path, "rb") as f:
    ent = plistlib.load(f)
if ent.get("com.apple.security.app-sandbox") is not True:
    sys.stderr.write("Error: staged entitlements missing com.apple.security.app-sandbox = true\n")
    sys.exit(2)
groups = ent.get("com.apple.security.application-groups")
if not isinstance(groups, list) or expected_group not in groups:
    sys.stderr.write(f"Error: staged entitlements missing app group '{expected_group}'\n")
    sys.exit(2)
PY

if [[ "$CODESIGN_IDENTITY" == "-" ]]; then
  echo "WARNING: No Apple Development / Developer ID signing certificate found; falling back to ad-hoc signing (compile-only)." >&2
  codesign --force --options runtime --identifier "$BUNDLE_ID" \
    --entitlements "$STAGE_ENTITLEMENTS" \
    --sign "-" "$STAGE_BUNDLE" >/dev/null
else
  codesign --force --options runtime --identifier "$BUNDLE_ID" \
    --entitlements "$STAGE_ENTITLEMENTS" \
    --sign "$CODESIGN_IDENTITY" "$STAGE_BUNDLE" >/dev/null
fi
codesign --verify --deep --strict "$STAGE_BUNDLE"

# Re-verify protected-directory identity and target safety immediately before replacing OUT_BUNDLE.
check_not_protected_dir "$OUT_BUNDLE" "--out"
if [[ -L "$OUT_BUNDLE" ]]; then
  echo "Error: --out became a symlink before replacement: $OUT_BUNDLE" >&2
  exit 2
fi
verify_existing_bundle_id "$OUT_BUNDLE" "--out"

mkdir -p "$(dirname "$OUT_BUNDLE")"
rm -rf "$OUT_BUNDLE"
cp -R "$STAGE_BUNDLE" "$OUT_BUNDLE"
codesign --verify --deep --strict "$OUT_BUNDLE"
echo "Built and signed $OUT_BUNDLE (identity: '$CODESIGN_IDENTITY', team: '$TEAM_ID')"
echo "NOTE: For SIP-enabled macOS activation, embed this bundle at"
echo "  Plugged-In Agent.app/Contents/Library/SystemExtensions/${EXPECTED_BASENAME}"
echo "  and sign the host app + extension with a provisioning profile carrying"
echo "  com.apple.developer.system-extension.install."
