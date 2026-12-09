#!/usr/bin/env bash
set -euo pipefail

# Build the plugged-in iPadOS/iOS probe consumer app:
#   1. Builds `packages/apple-surface/PluggedInFFI.xcframework` via `scripts/build-apple-xcframework.sh`.
#   2. Builds `PluggedInProbe.app` via `xcodebuild` for `iphoneos` (arm64), consuming the local
#      `PluggedInAppleSurface` Swift Package (`../packages/apple-surface`).
#   3. Optionally installs & launches on a connected physical iPad via `xcrun devicectl`
#      when `--install` (and optional `--device <UDID>` / `--launch`) is passed.
#
# Environment overrides:
#   DEVELOPMENT_TEAM   Apple Developer Team ID (auto-detected from wildcard provisioning
#                      profiles if unset).
#   BUNDLE_ID          Bundle identifier (default: dev.pluggedin.iosprobe).
#   CONFIGURATION      Xcode build configuration (default: Release).
#   CARGO_TARGET_DIR   Rust target dir (default: <repo>/target-ios).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
IOS_PROBE_DIR="${REPO_ROOT}/ios-probe"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target-ios}"
export CARGO_TARGET_DIR

CONFIGURATION="${CONFIGURATION:-Release}"
BUNDLE_ID="${BUNDLE_ID:-dev.pluggedin.iosprobe}"
DO_INSTALL=0
DO_LAUNCH=0
DEVICE_UDID="${IOS_DEVICE_UDID:-}"
DIAL_HOST=""
LISTEN_PORT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install)
      DO_INSTALL=1
      shift
      ;;
    --launch)
      DO_INSTALL=1
      DO_LAUNCH=1
      shift
      ;;
    --device)
      DEVICE_UDID="$2"
      shift 2
      ;;
    --team)
      DEVELOPMENT_TEAM="$2"
      shift 2
      ;;
    --bundle-id)
      BUNDLE_ID="$2"
      shift 2
      ;;
    --dial)
      DIAL_HOST="$2"
      shift 2
      ;;
    --port)
      LISTEN_PORT="$2"
      shift 2
      ;;
    --debug)
      CONFIGURATION="Debug"
      shift
      ;;
    -h|--help)
      sed -n '4,18p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

echo "==> [1/3] Building PluggedInFFI.xcframework..."
bash "${SCRIPT_DIR}/build-apple-xcframework.sh"

# Auto-detect a local Apple Developer Team ID from any installed wildcard provisioning profile
# (or first valid provisioning profile matching the requested device UDID) if DEVELOPMENT_TEAM is unset.
detect_team_id() {
  local profile team app_id
  for dir in \
    "${HOME}/Library/Developer/Xcode/UserData/Provisioning Profiles" \
    "${HOME}/Library/MobileDevice/Provisioning Profiles"; do
    [[ -d "${dir}" ]] || continue
    for profile in "${dir}"/*.mobileprovision; do
      [[ -f "${profile}" ]] || continue
      if [[ -n "${DEVICE_UDID}" ]] && ! security cms -D -i "${profile}" 2>/dev/null | grep -q "${DEVICE_UDID}"; then
        continue
      fi
      app_id="$(security cms -D -i "${profile}" 2>/dev/null | plutil -extract Entitlements.application-identifier raw -o - - 2>/dev/null || true)"
      if [[ "${app_id}" == *".*" ]]; then
        team="$(security cms -D -i "${profile}" 2>/dev/null | plutil -extract TeamIdentifier.0 raw -o - - 2>/dev/null || true)"
        if [[ -n "${team}" ]]; then
          echo "${team}"
          return 0
        fi
      fi
    done
  done
  return 1
}

if [[ -z "${DEVELOPMENT_TEAM:-}" ]]; then
  DEVELOPMENT_TEAM="$(detect_team_id || true)"
fi

# CFBundleVersion must be a strictly numeric, monotonic build integer: CI sets BUILD_NUMBER,
# local builds fall back to the commit count. The commit SHA goes in PluggedInBuildSHA/SWBuildSHA.
BUILD_NUMBER="${BUILD_NUMBER:-$(git -C "${REPO_ROOT}" rev-list --count HEAD 2>/dev/null || echo 1)}"
if ! [[ "${BUILD_NUMBER}" =~ ^[0-9]+$ ]] || [[ "${BUILD_NUMBER}" -lt 1 ]]; then
  echo "ERROR: BUILD_NUMBER '${BUILD_NUMBER}' must be a positive integer for CFBundleVersion." >&2
  exit 2
fi
BUILD_SHA="${PLUGGED_IN_BUILD_SHA:-$(git -C "${REPO_ROOT}" rev-parse --short=12 HEAD 2>/dev/null || echo dev)}"

DERIVED_DATA="${CARGO_TARGET_DIR}/xcode-derived"
echo "==> [2/3] Building PluggedInProbe.app via xcodebuild (${CONFIGURATION}, iphoneos arm64)..."

XCODE_ARGS=(
  -project "${IOS_PROBE_DIR}/PluggedInProbe.xcodeproj"
  -scheme PluggedInProbe
  -configuration "${CONFIGURATION}"
  -sdk iphoneos
  -derivedDataPath "${DERIVED_DATA}"
  ARCHS=arm64
  ONLY_ACTIVE_ARCH=YES
  PRODUCT_BUNDLE_IDENTIFIER="${BUNDLE_ID}"
  CURRENT_PROJECT_VERSION="${BUILD_NUMBER}"
  PLUGGED_IN_BUILD_SHA="${BUILD_SHA}"
)
echo "    Version 0.2.0 build ${BUILD_NUMBER} (${BUILD_SHA})"

if [[ -n "${DEVELOPMENT_TEAM:-}" ]]; then
  echo "    Using DEVELOPMENT_TEAM=${DEVELOPMENT_TEAM} (bundle=${BUNDLE_ID})"
  XCODE_ARGS+=(
    DEVELOPMENT_TEAM="${DEVELOPMENT_TEAM}"
    -allowProvisioningUpdates
  )
else
  echo "    No wildcard provisioning team detected; building unsigned verification artifact (CODE_SIGNING_ALLOWED=NO)."
  XCODE_ARGS+=(
    CODE_SIGNING_ALLOWED=NO
    CODE_SIGNING_REQUIRED=NO
  )
fi

xcodebuild "${XCODE_ARGS[@]}" build

APP_BUNDLE="${DERIVED_DATA}/Build/Products/${CONFIGURATION}-iphoneos/PluggedInProbe.app"
if [[ ! -d "${APP_BUNDLE}" ]]; then
  echo "ERROR: Expected app bundle not found at ${APP_BUNDLE}" >&2
  exit 1
fi
echo "    Built app bundle: ${APP_BUNDLE}"
PLIST="${APP_BUNDLE}/Info.plist"
SHORT_VERSION="$(plutil -extract CFBundleShortVersionString raw -o - "${PLIST}")"
BUNDLE_VERSION="$(plutil -extract CFBundleVersion raw -o - "${PLIST}")"
PLIST_SHA="$(plutil -extract PluggedInBuildSHA raw -o - "${PLIST}")"
if [[ "${SHORT_VERSION}" != "0.2.0" ]] || ! [[ "${BUNDLE_VERSION}" =~ ^[0-9]+$ ]] || [[ "${PLIST_SHA}" != "${BUILD_SHA}" ]]; then
  echo "ERROR: bundle versioning check failed (short=${SHORT_VERSION} build=${BUNDLE_VERSION} sha=${PLIST_SHA})" >&2
  exit 1
fi
echo "    Info.plist: CFBundleShortVersionString=${SHORT_VERSION} CFBundleVersion=${BUNDLE_VERSION} PluggedInBuildSHA=${PLIST_SHA}"

if [[ "${DO_INSTALL}" -eq 1 ]]; then
  if [[ -z "${DEVICE_UDID}" ]]; then
    DEVICE_UDID="$(xcrun devicectl list devices 2>/dev/null | awk '/available \(paired\)/ { for (i=1;i<=NF;i++) if ($i ~ /^[0-9A-F]{8}-[0-9A-F]{16}$/) { print $i; exit } }' || true)"
  fi
  if [[ -z "${DEVICE_UDID}" ]]; then
    echo "ERROR: No paired available iOS/iPadOS device found. Pass --device <UDID>." >&2
    exit 1
  fi
  echo "==> [3/3] Installing PluggedInProbe.app onto device ${DEVICE_UDID}..."
  xcrun devicectl device install app --device "${DEVICE_UDID}" "${APP_BUNDLE}"

  if [[ "${DO_LAUNCH}" -eq 1 ]]; then
    LAUNCH_ARGS=()
    [[ -n "${DIAL_HOST}" ]] && LAUNCH_ARGS+=(--dial "${DIAL_HOST}")
    [[ -n "${LISTEN_PORT}" ]] && LAUNCH_ARGS+=(--port "${LISTEN_PORT}")
    echo "==> Launching ${BUNDLE_ID} on ${DEVICE_UDID}..."
    if [[ "${#LAUNCH_ARGS[@]}" -gt 0 ]]; then
      xcrun devicectl device process launch --device "${DEVICE_UDID}" "${BUNDLE_ID}" "${LAUNCH_ARGS[@]}"
    else
      xcrun devicectl device process launch --device "${DEVICE_UDID}" "${BUNDLE_ID}"
    fi
  fi
else
  echo "==> [3/3] Done (pass --install or --launch to deploy via xcrun devicectl)."
fi
