#!/usr/bin/env bash
# Produce one signed upgrade candidate. Only package-android can publish it.
set -euo pipefail
umask 077

cd -- "$(dirname -- "$0")/../../.."
repo=$PWD
android=$repo/clients/android
review=$repo/scripts/client-cost/release.py
commit=$(python3 -I -B "$review" preflight android)
[[ "$commit" =~ ^[0-9a-f]{40}$ && "$commit" == "$(git rev-parse HEAD)" ]]
candidate=$repo/deploy/evidence/client-efficiency/$commit/candidate
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
signer=$sdk/build-tools/35.0.1/apksigner
credentials=${LOOM_ANDROID_SIGNING_ENV_FILE:-$repo/deploy/android/android-signing.env}
workers=${LOOM_ANDROID_GRADLE_WORKERS:-4}
[[ -n "$sdk" && -x "$signer" ]] || { echo "Android SDK or apksigner missing" >&2; exit 1; }
[[ -r "$credentials" ]] || { echo "Android signing configuration missing" >&2; exit 1; }
[[ "$workers" =~ ^[1-4]$ ]] || { echo "Expected 1 to 4 Gradle workers" >&2; exit 1; }

# Reserve this commit before touching shared build outputs. On failure only
# release an empty reservation. Never overwrite a signed candidate.
mkdir -m 0700 "$candidate"
trap 'rmdir "$candidate" 2>/dev/null || true' EXIT
"$android/scripts/build-mobile-aar.sh"
aar=$android/app/libs/loom-box.aar
aar_digest=$(sha256sum "$aar" | cut -d' ' -f1)
(
    # Only the signing build needs access to the keystore.
    set +x
    set -a
    # shellcheck disable=SC1090
    source "$credentials"
    set +a
    cd "$android"
    ./gradlew --no-daemon --max-workers="$workers" \
        -PloomSourceCommit="$commit" -PloomAarSha256="$aar_digest" \
        testDebugUnitTest lintRelease assembleRelease
)
apk=$android/app/build/outputs/apk/release/app-release.apk
"$signer" verify "$apk"
python3 -I -B scripts/client-cost/verify.py android "$android/app/build/test-results/testDebugUnitTest"
go test -count=1 -json ./internal/androidrelease -run '^TestAndroidNativeArchiveBinding$' \
    -args -android-apk "$apk" -android-aar "$aar" |
    python3 -I -B scripts/client-cost/verify.py android-archive

[[ "$(git rev-parse HEAD)" == "$commit" && "$(sha256sum "$aar" | cut -d' ' -f1)" == "$aar_digest" ]]
git diff --quiet "$commit" -- clients/android mobile/loomcore internal protocol scripts third_party go.mod go.sum
install -m 0600 "$aar" "$candidate/loom-box.aar"
install -m 0600 "$apk" "$candidate/loom-android.apk"
cmp "$aar" "$candidate/loom-box.aar"
cmp "$apk" "$candidate/loom-android.apk"
echo "Signed candidate ready for in-place upgrade checks."
