#!/usr/bin/env bash
# Install the Linux build dependencies and unpack the network lab kernel, reusing the package
# lists and .deb files that action.yml keeps in $APT_KEEP.
#
# With a restored $APT_KEEP nothing is downloaded. When it is empty, or no longer fits the
# runner image or the archive, each step refreshes the lists and runs once more.
set -euo pipefail

: "${APT_KEEP:?}" "${RUNNER_TEMP:?}" "${GITHUB_ENV:?}" "${GITHUB_WORKSPACE:?}"

apt=(
  -o "Dir::State::Lists=$APT_KEEP/lists"
  -o "Dir::Cache::Archives=$APT_KEEP/archives"
  -o APT::Keep-Downloaded-Packages=true
)

refresh() {
  sudo apt-get "${apt[@]}" update
  refreshed=1
}

# Run a step from the lists at hand, and once more from fresh lists if it fails.
with_lists() {
  if [[ -z "$refreshed" ]]; then
    "$@" && return
    echo "setup-linux: $1 failed with the kept lists; refreshing them"
    refresh
  fi
  "$@"
}

install_packages() {
  sudo apt-get "${apt[@]}" install -y --no-install-recommends \
    mold pkg-config cmake clang libclang-dev \
    libwayland-dev libxkbcommon-dev \
    libpipewire-0.3-dev \
    libgstreamer1.0-dev libgstreamer-plugins-base1.0-dev \
    libva-dev libdrm-dev libvulkan-dev mesa-vulkan-drivers \
    nftables iproute2 conntrack \
    qemu-system-x86 busybox-static cpio acl unzip
}

# Sets $version to the kernel that linux-image-generic names, and downloads its packages. A
# file already here with the right hash is not fetched again.
download_kernel() {
  local kernel
  kernel=$(apt-cache "${apt[@]}" depends linux-image-generic |
    awk '/Depends: linux-image-[0-9].*-generic$/ && !k {k = $2} END {print k}') || return
  [[ -n "$kernel" ]] || return
  version=${kernel#linux-image-}
  (cd "$APT_KEEP/kernel" &&
    apt-get "${apt[@]}" download "$kernel" "linux-modules-$version" "linux-modules-extra-$version")
}

refreshed=
mkdir -p "$APT_KEEP"/{lists,archives}/partial "$APT_KEEP/kernel" "$APT_KEEP/tools"
[[ -n "$(find "$APT_KEEP/lists" -maxdepth 1 -name '*Release')" ]] || refresh

with_lists install_packages

# Install pinned cargo-deny so scripts/check.sh enforces licenses and advisories in CI.
if ! command -v cargo-deny >/dev/null 2>&1; then
  deny_ver="0.20.2"
  deny_sha="9f12ed4c49936e09b48bf862b595cde2fe64fcbd9d74dfacac6131ca824c8d5f"
  deny_tar="$RUNNER_TEMP/cargo-deny-${deny_ver}.tar.gz"
  curl -fsSL "https://github.com/EmbarkStudios/cargo-deny/releases/download/${deny_ver}/cargo-deny-${deny_ver}-x86_64-unknown-linux-musl.tar.gz" -o "$deny_tar"
  echo "${deny_sha}  ${deny_tar}" | sha256sum -c -
  sudo tar -xzf "$deny_tar" --strip-components=1 -C /usr/local/bin "cargo-deny-${deny_ver}-x86_64-unknown-linux-musl/cargo-deny"
  rm -f "$deny_tar"
fi

# Install pinned ast-grep: scripts/check.sh runs scripts/ast-grep.sh, which hard-fails when CI is
# set and ast-grep is missing. The release archive is kept in $APT_KEEP so a restored cache skips
# the download. Use the gnu build so it runs on Ubuntu runners without ld-musl.
if ! command -v ast-grep >/dev/null 2>&1; then
  ast_grep_ver="0.51.4"
  ast_grep_sha="d45e3e09868fe7feda84a8d3ea507529c651b5a251e4a39b628a4030180b02e1"
  ast_grep_zip="$APT_KEEP/tools/ast-grep-${ast_grep_ver}-x86_64-unknown-linux-gnu.zip"
  if [[ ! -f "$ast_grep_zip" ]]; then
    curl -fsSL "https://github.com/ast-grep/ast-grep/releases/download/${ast_grep_ver}/app-x86_64-unknown-linux-gnu.zip" -o "$ast_grep_zip"
  fi
  echo "${ast_grep_sha}  ${ast_grep_zip}" | sha256sum -c -
  sudo unzip -o -j "$ast_grep_zip" ast-grep -d /usr/local/bin
  sudo chmod 0755 /usr/local/bin/ast-grep
fi

# The hosted runner kernel lacks sch_netem and sch_tbf. Boot the distro kernel under KVM for
# patchbay only. The guest uses a read-only host filesystem.
version=
with_lists download_kernel
pipx install virtme-ng==1.42
sudo setfacl -m "u:$(id -un):rw" /dev/kvm
lab="$RUNNER_TEMP/lab"
mkdir -p "$lab"
for deb in "$APT_KEEP"/kernel/*-"$version"_*.deb; do dpkg-deb -x "$deb" "$lab"; done
depmod -b "$lab" "$version"
echo "LAB_KERNEL=$lab/boot/vmlinuz-$version" >> "$GITHUB_ENV"
echo "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=$GITHUB_WORKSPACE/scripts/ci-linux-runner.sh" >> "$GITHUB_ENV"

# apt leaves its lock and partial/ readable by root alone, which the cache step cannot archive.
sudo rm -rf "$APT_KEEP"/{lists,archives}/{lock,partial}
sudo chown -R "$(id -u):$(id -g)" "$APT_KEEP"
