#!/usr/bin/env bash
# Each real Mixed session has its own loopback, resolver and mount namespace.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
if [[ $# != 2 || ! $2 =~ ^[0-9a-f]{64}$ ]]; then
    echo 'usage: linux-mixed.sh reviewed-linux-executable expected-sha256' >&2
    exit 2
fi
export LOOM_LINUX_MIXED_EXECUTABLE
LOOM_LINUX_MIXED_EXECUTABLE=$(realpath -e -- "$1")
[[ -f $LOOM_LINUX_MIXED_EXECUTABLE && -x $LOOM_LINUX_MIXED_EXECUTABLE ]]
check_native() {
    [[ $(sha256sum -- "$LOOM_LINUX_MIXED_EXECUTABLE" | cut -d' ' -f1) == "$2" ]]
}
check_native "$@"
mkdir -p deploy/evidence
report=$(mktemp -d "$PWD/deploy/evidence/client-mixed.XXXXXXXX")
echo "$report"
scratch=$(mktemp -d)
trap 'rm -f -- "$scratch/loom" "$scratch/linux.test" "$scratch/control.test"; rmdir -- "$scratch"' EXIT
export LOOM_MEMBER_CLI="$scratch/loom"
go build -trimpath -o "$LOOM_MEMBER_CLI" ./cmd/loom
go test -c -o "$scratch/linux.test" ./internal/linuxclient
go test -c -o "$scratch/control.test" ./internal/control
git rev-parse HEAD > "$report/commit"
sha256sum "$scratch/linux.test" "$scratch/control.test" "$LOOM_MEMBER_CLI" "$LOOM_LINUX_MIXED_EXECUTABLE" > "$report/inputs"
unset HTTPS_PROXY HTTP_PROXY ALL_PROXY https_proxy http_proxy all_proxy
cases=(
    TestNativeWGPeerAlternateKeepsAnotherPeerOnPrimary
    TestNativeHy2PeerAlternateKeepsAnotherPeerOnPrimary
    TestOfficialLinuxWGListenerFailureKeepsHy2AndTCPThenRecovers
    TestOfficialLinuxEntryScopeExpansionKeepsNativeAndExistingTCP
    TestOfficialLinuxNativeFixedExitPreservesDatagrams
    TestOfficialLinuxNativeFixedExitPreservesHy2Datagrams
    TestOfficialLinuxNativeFixedExitRecoversPrimary
    TestOfficialLinuxNativeFixedExitAddsCarrierToExistingTCP
    TestRealLocalNetworkProjectedSegmentsAndWithdrawal
    TestRealLocalNetworkIdentityProjectedSegmentsAndWithdrawal
    TestNativeNodeServiceMixedTCPAndUDP
    TestOfficialLinuxNativeInternetAndLANScopesKeepConcurrentConnections
    TestOfficialLinuxMixedPerServicePolicyChoice
    TestOfficialLinuxNativeBusinessFailureChangesOnlyNewTargetConnections
    TestOfficialLinuxNativeWGFailureChangesOnlyNewTargetConnections
    TestOfficialLinuxNativeBusinessBackgroundRecoveryKeepsExistingTCP
    TestOfficialLinuxNativeWGBackgroundRecoveryKeepsExistingTCP
    TestOfficialLinuxHy2ListenerAdditionAndRemovalKeepsOtherSockets
    TestNativeMixedTwoHopConnectWaitsForTarget
)
for name in "${cases[@]}"; do
    check_native "$@"
    log="$report/$name.log"
    (
        exec 6</proc/1/ns/user 7</proc/1/ns/net 8</proc/1/ns/mnt
        if [[ $name == TestNativeNodeServiceMixedTCPAndUDP ]]; then
            cd internal/control
            export LOOM_SING_BOX_EXECUTABLE="$LOOM_LINUX_MIXED_EXECUTABLE"
            # The three runtimes use only loopback in this fresh namespace.
            test_command=(bash -eu -c '
                [[ -e /proc/self/fd/7 && ! /proc/self/ns/net -ef /proc/self/fd/7 ]]
                ip link set dev lo up
                exec "$@"
            ' -- "$scratch/control.test")
        else
            cd internal/linuxclient
            test_command=("$scratch/linux.test" -loom-initial-namespace-fd=6)
        fi
        exec unshare --user --map-root-user --net --mount --propagation private -- \
            "${test_command[@]}" -test.v -test.timeout=4m -test.count=1 -test.run="^$name$"
    ) > "$log" 2>&1
    grep -qx "=== RUN   $name" "$log"
    grep -q "^--- PASS: $name " "$log"
    if grep -qE -- '--- (SKIP|FAIL):' "$log"; then exit 1; fi
    if [[ $name == TestNativeMixedTwoHopConnectWaitsForTarget || $name == TestNativeNodeServiceMixedTCPAndUDP ]]; then
        for transport in wireguard hysteria2; do
            grep -qE "^[[:space:]]*--- PASS: $name/$transport " "$log"
        done
    fi
    echo "$name" | tee -a "$report/passed"
done
check_native "$@"
