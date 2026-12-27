#!/usr/bin/env python3
"""Require execution of selected client regression tests, even after a branch change."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import sys
from xml.etree import ElementTree

# These names refer to behavioral tests. Replace the reference when replacing
# a test. A renamed, skipped or removed case must not silently turn green.
GO = {
    "shared": {
        "loom/internal/control": (
            "TestDeviceConfigurationWaitRechecksAuthorityAndKeepsAuthenticationProgress",
            "TestDeviceConfigurationWaitRejectsAmbiguousAndUnboundedRequests",
            "TestDeviceConfigurationWaitDoesNotAdvertiseOnAnImmediateRead",
            "TestDeviceConfigurationWaitEndsOnClientDisconnect",
            "TestDeviceConfigurationWaitConfirmsIntervalsOnlyOnRequest",
        ),
        "loom/internal/deviceclient": (
            "TestConfigurationFollowDetectsChangedRangeFilesWithoutAuthorizingContent",
            "TestConfigurationFollowRejectsStaleAndDeniedHandoffs",
            "TestConfigurationFollowNeverRenewsAnUnusedSocket",
            "TestAwaitConfigurationDoesNotLetUnchangedMemberCancelFreshEnvelope",
        ),
        "loom/internal/clientadapter": (
            "TestQuietStandbyHoldsUnneededProbeWithoutRenewingItsSample",
        ),
    },
    "windows": {
        "loom/clients/windows": (
            "TestWindowsConfigurationFollowsWhileReportIOIsBlockedAndJoinsCancellation",
            "TestWindowsReportsOnlyRuntimeTransitions",
        ),
    },
    "mobile": {
        "loom/mobile/loomcore": (
            "TestAndroidDeviceRequestReleasesCallRegardlessOfOutcome",
            "TestAndroidDeviceRequestCancellationDuringCall",
            "TestAndroidReportReservationDoesNotChangeActiveProfileOrPermitStaleWrites",
            "TestOnlyConfigurationWaitSuppressesClientTCPKeepalive",
        ),
    },
    "android-native": {
        "github.com/sagernet/sing-box/common/nodeservice": (
            "TestScreenOffDrainsOnlyAdmittedStreams",
        ),
        "github.com/sagernet/sing-tun": (
            "TestFilteredReaderStopsBeforeDescriptorRelease",
        ),
    },
    "native": {
        "github.com/sagernet/sing-box/common/multipath": (
            "TestDatagramPreparationHandoff",
            "TestDownloadWaitBoundedByApplicationProgress",
            "TestDownloadWaitAdvancesOnFreshRequest",
            "TestExitDatagramBreaksIdleTieOnRecentJoin",
            "TestDatagramIdleAfterJoin",
            "TestDatagramIdleReturnFollowsRequest",
            "TestDatagramIdleReturnWithoutFeedback",
            "TestBlockedDownloadRechecksBeforeReplacement",
            "TestBlockedReadWhenLastRequestLeavesQueue",
            "TestBlockedDownloadKeepsDatagramAssociation",
        ),
        "github.com/sagernet/sing-box/protocol/group": (
            "TestDatagramDownloadCheckerThroughLease",
            "TestUnsentOpenProofAppliesOnlyToFirstAlternate",
            "TestAdditionalCarrierCannotReplayAnAmbiguousOpenOrReopenAnEstablishedFlow",
            "TestFirstCarrierLeavesHealthySingleDeniedAndCanceledAlone",
        ),
        "github.com/sagernet/sing-box/protocol/hysteria2": (
            "TestInitialOpenBeforeHy2Transport",
            "TestNativeHy2TCPAdmissionDenialKeepsAuthorizedSession",
        ),
        "github.com/sagernet/sing-quic/hysteria2": (
            "TestNativeOpenLostResponseMayHaveReachedExit",
        ),
        "github.com/sagernet/sing-box/protocol/wireguard": (
            "TestDownloadUsesOnlyBoundWireGuardTransportEcho",
            "TestDownloadRechecksBindingAndCoalescesOnlyRunningEcho",
        ),
        "github.com/sagernet/quic-go": (
            "TestDownloadCheckWaitsForFreshAuthenticatedTraffic",
            "TestDownloadDeadlineNeedsMeasuredAndPackedPing",
            "TestDownloadRequiresFullResponseWindow",
        ),
    },
}
ANDROID = {
    "io.github.scisaga.loom.vpn.RuntimeConfigurationLoopTest": (
        "continuedWaitResetsRetryAndDoesNotCrossBindingOrSessionChanges",
        "networkLossCancelsAnActiveWaitAndTheNextBindingResumesImmediately",
        "changingABindingInterruptsTheBlockingPrivateCallOnTheServiceDispatcher",
    ),
    "io.github.scisaga.loom.vpn.RuntimeReportLoopTest": (
        "onlyAnUnconfirmedSendRetriesWithoutAnEvent",
        "changeDuringDeliveryCoalescesPendingNotifications",
    ),
    "io.github.scisaga.loom.route.MeasurementSelectionTest": (
        "reservedReadbackSkipsOnlyTheImmediateCheckAndAlwaysReleases",
    ),
}


def verify_go(suite, lines):
    expected = GO[suite]
    needed = {(package, test) for package, tests in expected.items() for test in (*tests, None)}
    logs = defaultdict(list)
    failed = set()
    for line in lines:
        # The native runner combines Go's test events and tool diagnostics.
        # Preserve diagnostics without mistaking them for a completed test.
        if isinstance(line, bytes):
            line = line.decode(errors="replace")
        if not line.lstrip().startswith("{"):
            print(line, file=sys.stderr, end="")
            continue
        event = json.loads(line)
        package, action = event.get("Package"), event["Action"]
        test = event.get("Test")
        if action in ("output", "build-output"):
            logs[package].append(event["Output"])
        if action in ("fail", "build-fail"):
            failed.add(package)
        if action == "pass":
            needed.discard((package, test))
        if test is None and action in ("pass", "skip"):
            logs.pop(package, None)
    for output in logs.values():
        sys.stderr.writelines(output)
    if failed or needed:
        missing = sorted(f"{pkg}.{test or '(package)'}" for pkg, test in needed)
        raise ValueError(f"failed packages {failed}, missing passes {missing}")
    return sum(map(len, expected.values()))


def verify_android(directory):
    required = {(group, test) for group, tests in ANDROID.items() for test in tests}
    pending = required.copy()
    for path in directory.glob("TEST-*.xml"):
        for case in ElementTree.parse(path).iter("testcase"):
            key = (case.get("classname"), case.get("name"))
            if key in required:
                if key not in pending or any(case.find(k) is not None for k in ("skipped", "failure", "error")):
                    raise ValueError(f"duplicate or unsuccessful test {key}")
                pending.remove(key)
    if pending:
        raise ValueError(f"missing Android passes {sorted(pending)}")
    return len(required)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=(*GO, "android"))
    parser.add_argument("results", nargs="?", type=Path, help="JUnit XML directory or go test -json log")
    args = parser.parse_args()
    if args.suite == "android":
        if not args.results:
            parser.error("Android requires the test result directory")
        count = verify_android(args.results)
    elif args.results:
        with args.results.open("rb") as lines:
            count = verify_go(args.suite, lines)
    else:
        count = verify_go(args.suite, sys.stdin.buffer)
    print(f"{args.suite} verified {count} client regression cases")


if __name__ == "__main__":
    main()
