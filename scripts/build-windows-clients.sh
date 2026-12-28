#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
output_root="$repo_root/out"
component_root="${LOOM_WINDOWS_COMPONENT_DIR:-$repo_root/deploy/staging}"
platform_public_key="${PLATFORM_SIGNING_PUB:-$repo_root/deploy/keys/platform-signing.pub}"
cd "$repo_root"
source_date_epoch="${SOURCE_DATE_EPOCH:-$(git show -s --format=%ct HEAD)}"
if [[ ! $source_date_epoch =~ ^[0-9]+$ ]] || (( source_date_epoch < 315532800 )); then
  echo "SOURCE_DATE_EPOCH must be a Unix timestamp representable by ZIP" >&2
  exit 1
fi
if [[ -n "${LOOM_WINDOWS_SIGN_CERT:-}" || -n "${LOOM_WINDOWS_TIMESTAMP_URL:-}" || "${LOOM_WINDOWS_REQUIRE_SIGNED:-0}" == 1 ]]; then
  if [[ -z "${LOOM_WINDOWS_SIGN_CERT:-}" || -z "${LOOM_WINDOWS_TIMESTAMP_URL:-}" ]]; then
    echo "signed builds require LOOM_WINDOWS_SIGN_CERT and LOOM_WINDOWS_TIMESTAMP_URL" >&2
    exit 1
  fi
  python3 scripts/client-cost/release.py check windows
  command -v powershell.exe >/dev/null
  command -v wslpath >/dev/null
fi
mkdir -p "$output_root"
if ! command -v flock >/dev/null 2>&1; then
  echo "flock is required to serialize Windows client builds" >&2
  exit 1
fi
exec 9>"$output_root/.windows-build.lock"
if ! flock -n 9; then
  echo "another Windows client build is already running" >&2
  exit 1
fi

if [[ ! -f "$platform_public_key" ]]; then
  echo "missing trusted platform public key: $platform_public_key" >&2
  exit 1
fi
stage_root=$(mktemp -d "$output_root/.windows-build.XXXXXX")
cleanup() {
  rm -rf -- "$stage_root"
}
trap cleanup EXIT HUP INT TERM
artifacts=()
staged_platform_public_key="$stage_root/platform-signing.pub"
install -m 0644 "$platform_public_key" "$staged_platform_public_key"
platform_public_key_value=$(tr -d '\r\n' < "$staged_platform_public_key")

# Derive the build coordinate from the current component implementation. Verify
# both staged architectures before compiling any application edition.
cat > "$stage_root/verify-current-windows.go" <<'GO'
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"loom/internal/clientcomponent"
)

func main() {
	if len(os.Args) == 1 {
		fmt.Println(clientcomponent.DataPlaneVersion)
		return
	}
	if err := verify(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func verify() error {
	if len(os.Args) != 4 {
		return fmt.Errorf("expected public key and both staged component packages")
	}
	publicBody, err := os.ReadFile(os.Args[1])
	if err != nil {
		return err
	}
	publicKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(publicBody)))
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid trusted platform public key")
	}
	for i, arch := range []string{"amd64", "arm64"} {
		body, err := os.ReadFile(os.Args[i+2])
		if err != nil {
			return err
		}
		verified, err := clientcomponent.Verify(body, ed25519.PublicKey(publicKey))
		if err != nil {
			return fmt.Errorf("windows/%s component: %w", arch, err)
		}
		if verified.Manifest.OS != "windows" || verified.Manifest.Version != clientcomponent.DataPlaneVersion || verified.Manifest.Arch != arch {
			return fmt.Errorf("windows/%s component must be current version %s; got %s/%s/%s", arch,
				clientcomponent.DataPlaneVersion, verified.Manifest.OS, verified.Manifest.Version, verified.Manifest.Arch)
		}
	}
	return nil
}
GO
go build -trimpath -o "$stage_root/verify-current-windows" "$stage_root/verify-current-windows.go"
component_version=$("$stage_root/verify-current-windows")
for arch in amd64 arm64; do
  component="$component_root/loom-windows-dataplane-${component_version}-${arch}.zip"
  if [[ ! -f "$component" ]]; then
    echo "missing signed Windows data plane: $component" >&2
    exit 1
  fi
  install -m 0644 "$component" "$stage_root/windows-dataplane-${arch}.zip"
done
"$stage_root/verify-current-windows" "$staged_platform_public_key" \
  "$stage_root/windows-dataplane-amd64.zip" "$stage_root/windows-dataplane-arm64.zip"

archive_bundle() {
  local source_dir=$1
  local archive=$2
  local executable_name=$3
  local files=(
    "$executable_name"
    windows-dataplane.zip
    PREVIEW-NOTICE.txt
    LICENSE
    NOTICE
    licenses/gozxing-LICENSE
    licenses/golang-x-sys-LICENSE
    licenses/golang-x-sys-PATENTS
    licenses/golang-x-text-LICENSE
    licenses/golang-x-text-PATENTS
    licenses/golang-x-xerrors-LICENSE
    licenses/golang-x-xerrors-PATENTS
    licenses/yaml-v3-LICENSE
  )
  # ZIP stores local-time timestamps even with -X. Normalize every entry to the
  # source commit time under UTC so identical inputs produce identical bytes.
  (cd "$source_dir" && TZ=UTC touch -d "@$source_date_epoch" -- "${files[@]}")
  rm -f "$archive"
  if command -v zip >/dev/null 2>&1; then
    (cd "$source_dir" && TZ=UTC zip -q -X "$archive" "${files[@]}")
    return
  fi
  if command -v bsdtar >/dev/null 2>&1; then
    bsdtar -a -cf "$archive" -C "$source_dir" "${files[@]}"
    return
  fi
  if [[ -x /mnt/c/Windows/System32/tar.exe ]]; then
    local windows_archive windows_source
    windows_archive=$(wslpath -w "$archive")
    windows_source=$(wslpath -w "$source_dir")
    /mnt/c/Windows/System32/tar.exe -a -cf "$windows_archive" -C "$windows_source" "${files[@]}"
    return
  fi
  echo "cannot create Windows ZIP: install zip or bsdtar" >&2
  return 1
}

install_module_notices() {
  local bundle_dir=$1
  local license_dir="$bundle_dir/licenses"
  if [[ -L "$license_dir" ]]; then
    echo "refusing symlinked license directory: $license_dir" >&2
    return 1
  fi
  mkdir -p "$license_dir"

  local module_dir
  module_dir=$(go list -m -f '{{.Dir}}' github.com/makiuchi-d/gozxing)
  install -m 0644 "$module_dir/LICENSE" "$license_dir/gozxing-LICENSE"
  module_dir=$(go list -m -f '{{.Dir}}' golang.org/x/sys)
  install -m 0644 "$module_dir/LICENSE" "$license_dir/golang-x-sys-LICENSE"
  install -m 0644 "$module_dir/PATENTS" "$license_dir/golang-x-sys-PATENTS"
  module_dir=$(go list -m -f '{{.Dir}}' golang.org/x/text)
  install -m 0644 "$module_dir/LICENSE" "$license_dir/golang-x-text-LICENSE"
  install -m 0644 "$module_dir/PATENTS" "$license_dir/golang-x-text-PATENTS"
  module_dir=$(go list -m -f '{{.Dir}}' golang.org/x/xerrors)
  install -m 0644 "$module_dir/LICENSE" "$license_dir/golang-x-xerrors-LICENSE"
  install -m 0644 "$module_dir/PATENTS" "$license_dir/golang-x-xerrors-PATENTS"
  module_dir=$(go list -m -f '{{.Dir}}' gopkg.in/yaml.v3)
  install -m 0644 "$module_dir/LICENSE" "$license_dir/yaml-v3-LICENSE"
}

for arch in amd64 arm64; do
  staged_component="$stage_root/windows-dataplane-${arch}.zip"
  for edition in installed portable-mixed portable-tun; do
    artifact="loom-client-windows-${edition}-${arch}"
    bundle_dir="$stage_root/$artifact"
    target="$bundle_dir/${artifact}.exe"
    bundle="$stage_root/${artifact}.zip"
    subsystem_ldflag="-H=windowsgui"
    echo "building windows/${arch} ${edition}"
    mkdir -p "$bundle_dir"
    CGO_ENABLED=0 GOOS=windows GOARCH="$arch" go build -trimpath \
      -ldflags "-s -w ${subsystem_ldflag} -X main.buildEdition=${edition} -X main.buildPlatformPublicKey=${platform_public_key_value} -X loom/internal/version.Tag=windows-${edition}-${arch}" \
      -o "$target" ./clients/windows
    if [[ -n "${LOOM_WINDOWS_SIGN_CERT:-}" ]]; then
      powershell.exe -NoProfile -NonInteractive -File "$(wslpath -w "$repo_root/scripts/sign-windows-artifact.ps1")" \
        -Path "$(wslpath -w "$target")" -CertificateThumbprint "$LOOM_WINDOWS_SIGN_CERT" \
        -TimestampUrl "$LOOM_WINDOWS_TIMESTAMP_URL" -SignTool "${LOOM_WINDOWS_SIGNTOOL:-signtool.exe}"
    fi
    install -m 0644 "$staged_component" "$bundle_dir/windows-dataplane.zip"
    install -m 0644 "$repo_root/clients/windows/PREVIEW-NOTICE.txt" "$bundle_dir/PREVIEW-NOTICE.txt"
    install -m 0644 "$repo_root/LICENSE" "$bundle_dir/LICENSE"
    install -m 0644 "$repo_root/NOTICE" "$bundle_dir/NOTICE"
    install_module_notices "$bundle_dir"
    archive_bundle "$bundle_dir" "$bundle" "${artifact}.exe"
    echo "packaged $bundle"
    artifacts+=("$artifact")
  done
done

(
  cd "$stage_root"
  archives=()
  for artifact in "${artifacts[@]}"; do
    archives+=("${artifact}.zip")
  done
  sha256sum "${archives[@]}" > windows-clients-SHA256SUMS
)

# Build and verification failures before publication leave the previous set
# untouched. ZIPs are published first and the checksum list last; consumers
# treat that list as the set-level commit marker and reject partial publication.
for artifact in "${artifacts[@]}"; do
  mv -f "$stage_root/${artifact}.zip" "$output_root/${artifact}.zip"
  rm -f -- "$output_root/${artifact}.exe"
  old_bundle_dir="$output_root/$artifact"
  if [[ -L "$old_bundle_dir" ]]; then
    rm -f -- "$old_bundle_dir"
  elif [[ -d "$old_bundle_dir" ]]; then
    rm -rf -- "$old_bundle_dir"
  elif [[ -e "$old_bundle_dir" ]]; then
    echo "refusing unexpected legacy bundle path: $old_bundle_dir" >&2
    exit 1
  fi
done
mv -f "$stage_root/windows-clients-SHA256SUMS" "$output_root/windows-clients-SHA256SUMS"
for arch in amd64 arm64; do
  rm -f -- "$output_root/loom-client-windows-${arch}.exe"
done
trap - EXIT HUP INT TERM
cleanup
