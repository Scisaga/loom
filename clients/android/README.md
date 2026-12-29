# Loom Android client

This document defines the target client behavior. Implemented behavior, business
acceptance, and release status are tracked in [implementation status](../../docs/progress.md).
Target prototypes follow explicit requirements and the current models; existing
code and native screenshots document implementation and its gaps, not limits on the design.

Invitation QR codes, links and files carry only a transaction credential and
minimal pinned TLS coordinates. They contain no policies, device names or member
proofs. The existing protected identity is saved with this reference before the
first connection. After key binding, the authenticated private response supplies
the original signed enrollment proof and this device's configuration. The same
identity then stores that proof and LKG; existing keys and rollback floors remain
unchanged. Interrupted enrollment reuses its key and request ID.

## Normal user flow

First installation opens an empty profile catalog. Scan an invitation or import
an invitation file to add a profile. After local validation, Loom assigns the
next available suggested name, saves the pending profile, and starts the private
join. The profile can be renamed later. Dismissing the scanner or file picker
leaves the catalog as it was. The catalog also stays empty across restarts after
deleting the last disconnected profile.

Android 0.5.33 (signed release catalog 172) removes the older automatically
created `Loom A` row on upgrade when its protected slot is confirmed empty.
Profiles with enrollment data and user-named profiles remain available.

The connection page shows the only profile directly when the catalog has one
entry. With multiple entries it offers a picker. Browsing or renaming leaves an
active VPN running. An explicit connect or switch action sets the requested
profile. Runtime and selector readback establish the active profile, and business
observations are evaluated separately. [Android profile model](../../docs/clients/android-profile-model.md)

Scan opens a centered camera dialog over the current page. The square camera
viewport has no surrounding card; the underlying page keeps its scroll position
and pauses interaction. Close, outside tap and Back dismiss the dialog and release
its camera use cases. Permission and camera errors stay within the viewport.
Dismissed sessions cannot deliver queued scan results. A valid invitation opens
the joining progress for the new profile. The existing-profile recovery action
can still scan or import for that specific profile.

Each profile can enable multiple authorized Internet Services and select one
granted Policy for each. A profile can enable one Service with an empty range as
its fallback. Services keep explicit traffic ranges and separate HTTPS probe
URLs. LAN authorization and choices remain independent.
[Current business baseline](../../docs/core/control-model.md#服务与策略的当前业务基线)

For a fixed exit, Current Paths shows the exit, the active paths, and delivered
download and upload bytes for each path. The phone display stacks the two
values. The tablet display aligns them in columns. Path details show the full
chain, connection count, and reinjected bytes. The app reads current path
traffic while the connection page is in the foreground.
[Android 0.5.42 release record](../../docs/progress.md#android-和-windows-固定出口路径界面发布)

For a profile that predates explicit ranges, the existing signed configuration
import performs the authenticated forward replacement. It preserves the device
identity, original signed material, high-water/floor, latch and report sequence.
[Migration and release results](../../docs/progress.md#internet-service-范围重建)

## Shared client contract

The Android TUN inbound uses gVisor by default, as defined by the
[Android capture contract](../../docs/clients/client-runtime-model.md#android-capture-边界).
It adapts local TCP/UDP traffic to the existing native execution path; WG and Hy2
remain independent transports. UDP adaptation preserves the original domain/IP,
port, and payload. There is no additional stack setting or automatic system-stack
fallback. Enabling a stack implementation upgrade uses normal VPN stop/restart;
performance routing changes continue to preserve existing connections.

The Android app consumes a private `DeviceView` signed by an effective control,
with a continuous control membership proof and signer fact frontier. The view
contains stable authorization, eligible nodes and resources, and necessary
transport identity material. The client derives candidates and runtime inputs
for enabled Services, selected Policies and independent LAN choices. Measurements and
recommendations do not change that signed View. Enrollment, configuration sync,
and reporting use the private device
channel defined by the [Enrollment model](../../docs/core/enrollment-endpoint-model.md).

The protected Android Keystore store contains:

- the Ed25519 device identity, bootstrap capability, monotonic observed-fact floor,
  control membership proof, and complete signed LKG as one state record;
- the user's saved Policy and enabled state for each Internet Service, plus independent LAN choices;
- bounded business observations keyed by network generation.
- a deletable first-hop observation cache bound to the profile identity, exact
  authorized resource inputs and network generation; original sample times survive restart.

Enrollment claim/resume, configuration sync, and signed reporting all use the
TLS 1.3 private tunnel described by the certified endpoint generation. The
client pins its SPKI and proves the device key before HTTP is available.

`RouteCandidate.ID` maps directly to the same sing-box outbound and
`RouteCandidate.Scope` maps directly to its selector. The shared Go model makes
choices for each enabled Service within its selected Policy. Kotlin applies those choices and
publishes selector readback. Missing, expired, and prior-network results remain
`unknown`; Direct never receives a synthetic measurement. Access measures its own
qualified first hops and consumes shared directed-link and exit measurements.
Forward nodes measure their outgoing links, and each Internet exit measures its
applicable Service URLs. The access does not repeat the exit's URL checks across
every complete path. Limited end-to-end calibration and actual business evidence
retain their original target, measurement location, parameters and lifetime; a
success for one target does not establish another target's health.
Connection starts with an available allowed path while bounded exploration and
segmented measurements continue. A fixed exit remains fixed through every relay;
there is no fixed "2+1" budget or full candidate-by-URL scan. Measurement refresh,
sample validity, and minimum performance-switch interval are separate. Performance
switches keep existing connections and apply the preference to new connections.

The normal connection page shows the selected paths by Service. Diagnostics
can retain explicitly scoped historical results. It displays each measured
HTTPS target with its original candidate, result, sample time and expiry. A failed
candidate leaving selection retains its historical explanation; missing samples
remain unknown. UI expiry changes only the display, and normal stop or configuration
replacement does not restore cleared samples. VPN connection and actual business
outcomes remain separate. See the [business display projection](../../docs/clients/client-runtime-model.md#android-的业务观测展示).

After runtime readback, first-hop measurement uses protected underlay sockets and
a node-wide budget. Reporting, configuration sync, measurement, and UI operations
must not wait behind one shared network-operation lock. Successful samples can be
remeasured before expiry; identical in-flight work is shared.
These resource observations enter the original signed report and management
device page; they do not establish a Service's availability. Normal stop retains
the diagnostic cache but reports no current resource health. Revocation, changed
execution inputs or a different network generation prevent reuse; profile deletion
removes its cache. Corrupt cache bytes are retained and resource samples stay
unknown while authorized business execution remains independent.

Ordinary Direct has `final_exit=direct` and no managed hops. An authorized local
egress candidate also has no network hops, but retains this device's NodeID as
its logical final exit. Local egress has no entry hop, so entry-node scopes do not
apply and it needs no self-dial or inbound resource.
Where the HostAdapter supports local egress, the selected Policy must explicitly
authorize it. Candidate choice stays inside that Policy, including its final-exit
restriction. Rebuilding a candidate must preserve this distinction and its authorization source.

A verified signed View becomes the `CertifiedLKG` when authentication, member
proof, device binding, floor checks, and protected atomic write/readback succeed.
The profile becomes runtime `active` only after `Libbox.checkConfig`, libbox
startup, and selector apply/readback succeed. Runtime failure leaves the
authenticated LKG available for repair but does not mark the VPN active;
an older runtime may continue only if it remains authorized by the newly
verified View. Real DNS/HTTPS checks follow runtime application and determine business availability for their actual
Service and network generation. Missing authorized probe targets leave that
business scope `unknown` without blocking LKG acceptance or VPN operation;
a real target failure records its actual scope and can inform same-Policy recovery.
A single URL failure does not establish whole-Internet failure.
Process and device restart always revalidate the complete LKG and its
anti-rollback floor before projecting a runtime profile.

The signed report measures the executing primary APK as `agent` and the loaded
ABI's `libbox.so` as `sing-box`, independently of release expectations. The shared
core binds its executing code address to the APK inode and native ELF segment,
then hashes the same open APK and uncompressed library. An unavailable measurement
is omitted; it never falls back to a downloaded or expected digest. A loaded native
library does not imply a running VPN: the report's runtime state remains separate.

## Build

Required inputs are OpenJDK 17, Android SDK platform 35, build-tools 35.0.1,
and NDK 28.0.13004108. The AAR build pins sing-box 1.11.4 and binds libbox and
`mobile/loomcore` into the same Go runtime:

```bash
ANDROID_HOME=/opt/android-sdk bash ./scripts/build-mobile-aar.sh
ANDROID_HOME=/opt/android-sdk bash ./gradlew --no-daemon --max-workers=4 \
  testDebugUnitTest lintDebug assembleDebug
```

All Android builds use the same `versionName` and `versionCode` from `defaultConfig`.
Use the APK digest to identify the exact file tested. Release signing uses the ignored operator-owned
`../../deploy/android/android-signing.env`. `build-release.sh` refuses staged,
unstaged or untracked Android and shared Go inputs, rebuilds the AAR from `HEAD`, embeds the source commit
and AAR digest, runs unit tests and release lint, signs the APK, verifies its
signature, and confirms both APK native libraries are byte-identical to the
audited AAR. First complete the [candidate review](../../docs/operations/client-efficiency.md#签发前检查).
Only the upgrade to the signed candidate may still be pending.

```bash
ANDROID_HOME=/opt/android-sdk bash ./scripts/build-release.sh
```

Keep the resulting APK and AAR in the review's private `candidate/` directory.
Verify the upgrade from each delivered build to that exact APK, then complete the same review.
The AAR and APK carry the same reviewed `assets/loom/source-provenance.json`.
The release reader binds that record to the actual APK BuildConfig and both
native libraries. From the repository root, package the signed APK with its
original AAR using `loom release package-android -review-root "$PWD" -env .env -pubkey <public-key>
-apk <signed-apk> -aar <original-aar> -sdk <absolute-sdk-directory>
-generation <application-generation> -o <new-output-directory>`. Pass the
trusted source checkout as the review root. The command runs its full Python review before
signing a manifest. Pass the resulting `loom-android.apk` to the normal `release stage` and `release publish`
commands. The adjacent manifest and signature must remain with the APK.
The private Releases page provides all three files and exposes the original
component expectations; publication itself does not install an application.
See the [application manifest](../../docs/core/current-contract.md#android-应用-manifest-的规范字段)
and [publication workflow](../../docs/operations/configuration-model.md#签名发布记录到实际运行的闭环).

The package ID remains `io.github.scisaga.loom`; preserve its PKCS12 signing key
for upgrade continuity. A clean-install acceptance must use the signed release
APK, import a `.loom-invite` through the normal file or QR UI, complete claim with
the issuing control, connect through the normal VPN action, and confirm the signed report
from the private control service. Cellular/Wi-Fi transition evidence is required
for runtime acceptance and is tracked in [implementation status](../../docs/progress.md).

### Existing Debug installation to the existing Release signer

For an owned API 33+ installation whose original SDK Debug key is still available,
`scripts/prepare-debug-release-upgrade.py` prepares a private signature handoff.
It reads the same protected release-signing input, passes passwords to the pinned
SDK signer through stdin, and preserves every non-signature APK entry, including
the native libraries and source provenance. It performs no installation or publication:

```bash
python3 scripts/prepare-debug-release-upgrade.py \
  --debug-apk /absolute/demo-debug.apk --release-apk /absolute/demo-release.apk \
  --debug-keystore /absolute/demo-debug.keystore --sdk /absolute/android-sdk \
  --output /absolute/demo-private-handoff
```

The actual AndroidX signature-permission ownership prevented a data-only handoff
in device testing. The generated order is therefore compatibility transition,
terminal transition, then the exact original Release APK. The compatibility proof
temporarily permits the old signer to hand off installed data and signature
permissions; the terminal proof sets all old capabilities false. Shared UID,
rollback and authentication capabilities are never granted. An independent SDK
reader verifies the two exact original certificates, both proofs and their
capabilities; signed-payload tampering is rejected before handoff signing.

These flags do not establish revocation of every platform use of signing history.
The tested production Android build still allowed the installed old-certificate
instrumentation package, while an old Debug product update was actually rejected.
Keep the old key protected and update any owned observer to the Release signer.
Do not publish these private API 33+ transitions as generic updates for older
Android versions, replace the normal public APK, or claim that tool output alone
proves an on-device upgrade. Actual acceptance must retain the UID and all
profiles, decrypt their original Keystore slots, validate identities and monotonic
progress, and exercise normal Release join, connection, business and reports.
Regenerable observation caches may refresh without changing those identities.

`scripts/emulator-smoke.sh` runs the empty-profile UI check on an explicitly
selected API 35+ emulator. Use a fresh test profile; the script preserves existing
app data and system proxy, DNS, and VPN consent settings. The opt-in
`CertifiedRuntimeInstrumentedTest` additionally needs an isolated real control
fixture: it imports a signed invitation through DocumentsUI, exercises system VPN
consent, sends HTTPS through Hy2, and checks withdrawal, protected process
restart, and reauthorization against private signed reports. This debug emulator check does not replace
the release or physical-device acceptance above.

## Visual review in VS Code

Loom follows the Android light or dark appearance. Connection and switching
use a blue-violet primary button, while disconnect and cancellation use a
neutral outline. The profile chooser and service policies mark selection
separately from the running VPN and observed service availability.

The production Compose tree is the sole rendering source for native visual
regression screenshots. `LoomHomeRoute` owns
`StateFlow`, managers, Android permissions, and side effects;
`LoomHomeScreen` consumes only an immutable UI projection and is shared by the
Activity and screenshot fixtures. The fourteen committed references use Compose
Screenshot alpha16 with Chinese, light appearance, and font scale 1.0. Phone
scenes use `412×915dp`. The fixed-exit tablet scene uses `1280×800dp`. The set
covers a four-path fixed exit, a failed business observation, and empty connection
and configuration pages. The review tool compares each scene with its reference.
[Phone Current Paths](app/src/screenshotTestDebug/reference/io/github/scisaga/loom/HomeScreenshotTestKt/connectionFixedPaths_connection-fixed-paths_19522f27_0.png) · [Tablet Current Paths](app/src/screenshotTestDebug/reference/io/github/scisaga/loom/HomeScreenshotTestKt/connectionFixedPathsTablet_connection-fixed-paths-tablet_be5ea333_0.png)

The editable SVGs cover scan-first profile creation and enrollment, VPN
connection and switching, per-Service policy controls, and diagnostics.
Android 0.5.32 in signed release catalog 171 adds a profile after saving a
locally validated invitation. The connection page uses per-profile switches
when its available width reaches 1044dp. Catalog 170 shipped Android 0.5.31
with the earlier naming dialog.
[Android prototype index](../../assets/client/android/index.html)

From the repository root run:

```bash
scripts/ui-review preview android
scripts/ui-review verify android
```

Open `http://127.0.0.1:4173/index.html` with VS Code's built-in Simple Browser
while `scripts/ui-review serve` is running. No APK installation or preview
extension is required. The only recommended editor extension is the official
JetBrains Kotlin language server; rendering itself always goes through Gradle.
Do not edit reference PNGs by hand. Use `scripts/ui-review record all` only
after the complete Android and Windows gallery has been approved.
