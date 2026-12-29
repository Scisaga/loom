#!/usr/bin/env bash
set -euo pipefail
android_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source_dir=${1:-"$android_root/.build/sing-box-patched"}
overlay=$(mktemp)
trap 'rm -f "$overlay"' EXIT
python3 - "$source_dir" "$android_root" > "$overlay" <<'PY'
import json
from pathlib import Path
import sys

source, android = (Path(p).resolve() for p in sys.argv[1:])
tests = ("loom_start_test.go", "loom_packet_test.go")
print(json.dumps({"Replace": {
    str(source / "experimental/libbox" / test): str(android / "testdata" / test)
    for test in tests
}}))
PY
GOWORK=off go -C "$source_dir" test -count=1 -json -tags with_gvisor,with_clash_api,http2legacy -overlay "$overlay" \
    -run '^Test(LoomStartupSessionClaimOrExpire|LoomStartupHandshakeStopsWithSelection|LoomOnlyCurrentSelectionOwnsStartupAuthentication|AccessRejectsForeignPolicyEntryExitAndTarget|AccessRevocationCommitsBeforeUnmaterializedResourcePreparation|SupersededOptimizationCannotOverwritePolicyOrTargetChoice|QueuedDNSDeliveredOnReaderAttach|ScreenOffDrainsOnlyAdmittedStreams|GatewayHeartbeatCarriesReceiverAndBoundsSilentRead|GatewayNeedsIndependentTimeoutBeforeSuppressingPing|GatewayDetectsOneWayLossAfterAttach|OnlyWGNodeAttachmentBoundsUnacknowledgedReplies|FilteredReaderStopsBeforeDescriptorRelease|LoomDNSUsesCapturedLinkAndPrioritizesOnlyMappedRoutes|LoomCaptureRequiresExplicitActivation|LoomCaptureRangesPreserveExclusionsAndOrder|LoomNativeServiceInstallsOnlyTheBoundTable|LoomMappedCaptureDeliversWholeDatagrams)$' \
    ./protocol/group ./common/sourcepool github.com/sagernet/sing-quic/hysteria2 ./common/nodeservice ./transport/wireguard github.com/sagernet/sing-tun ./experimental/libbox
