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
        "loom/internal/clientcomponent": (
            "TestPublishedReleaseInputsRemainVerifiable",
        ),
        "loom/internal/control": (
            "TestDeviceConfigurationWaitRechecksAuthorityAndKeepsAuthenticationProgress",
            "TestDeviceConfigurationWaitRejectsAmbiguousAndUnboundedRequests",
            "TestDeviceConfigurationWaitDoesNotAdvertiseOnAnImmediateRead",
            "TestDeviceConfigurationWaitEndsOnClientDisconnect",
            "TestDeviceConfigurationWaitConfirmsIntervalsOnlyOnRequest",
            "TestVerifiedRangeTableMatchesNativeCanonicalJSON",
            "TestInternetRangeVotingReusesOnlyVerifiedOriginals",
            "TestInternetRangeDeviceDeliveryAppliesDeltaFromAuthenticatedBase",
        ),
        "loom/internal/deviceclient": (
            "TestConfigurationFollowDetectsChangedRangeFilesWithoutAuthorizingContent",
            "TestConfigurationFollowRejectsStaleAndDeniedHandoffs",
            "TestConfigurationFollowNeverRenewsAnUnusedSocket",
            "TestConfigurationFollowThirdMemberReleasesSilentReusedChannel",
            "TestConfigurationFollowRotatesAcrossOneIdleRound",
            "TestConfigurationFollowReusesOnlyDueMembers",
            "TestAwaitConfigurationCancelsAndJoinsPrivateRequests",
            "TestAwaitConfigurationRejectsFullUnchangedConfigurationIncludingAnotherSigner",
            "TestAwaitConfigurationDoesNotLetUnchangedMemberCancelFreshEnvelope",
            "TestVerifiedRangeReadRequiresExactFileSize",
            "TestDecodedInternetRangeCacheKeepsLargeRulesWithinBudget",
            "TestVerifiedRangeReadRereadsTheFileAndKeepsRulesOwned",
        ),
        "loom/internal/linuxclient": (
            "TestMixedCapturePreservesCertifiedRouting",
            "TestMixedCaptureFollowsCertifiedSelectorMembers",
        ),
        "loom/internal/clientruntime": (
            "TestWindowsNativeResourceBaseKeepsCertifiedTemplateAndCapture",
            "TestWindowsRangeCaptureMatchesCompleteAuthorization",
        ),
        "loom/internal/clientadapter": (
            "TestScopedServiceSetPreservesAccessFacilities",
            "TestNativeResourceBaseSeparatesAuthorityFromSenderDescriptions",
            "TestSenderAdditionAndRevocationDoNotReplaceStableFacilities",
            "TestResourceDescriptionsConfirmWithoutMaterializingUnusedSenders",
            "TestQuietStandbyHoldsUnneededProbeWithoutRenewingItsSample",
            "TestShortLivedSelectorsReleaseCompletedControlConnections",
            "TestInternetTargetAndServiceGrantsArePermissionOnlyUpdates",
            "TestResourceProjectionsPreserveRangeOwnership",
            "TestRuntimeDocumentRejectsAmbiguousProjections",
            "TestListenerDeltaPreservesEverySurvivingFacility",
            "TestRangeApplicationConfirmsCurrentContent",
            "TestRangeApplicationRejectsDifferentFacilitiesBeforeIO",
            "TestRuntimeRangeFieldPreservesExactValue",
            "TestRuntimeConfigKeepsRulesOutOfHostAndConfirmsBeforeUse",
            "TestRuntimeConfigSharesOnlyIdenticalRangeBytes",
            "TestNativeRangeDigestUsesActualProcessKeyEncoding",
            "TestNativeRangeServicesCompareDecodedKeysOnly",
            "TestRangeProjectionDoesNotAllocatePerRule",
        ),
    },
    "windows": {
        "loom/clients/windows": (
            "TestBrokerRefreshCoalescesPendingChanges",
            "TestGUIMisakaViewportUnchangedLayoutDoesNotMoveOrRebuild",
            "TestGUIProfileConnectingTimerOnlyChangesStatusIcon",
            "TestGUIProfileNameDraftSurvivesUnchangedPolling",
            "TestGUIStatusRefreshDoesNotRewriteUnchangedControls",
            "TestInstalledBrokerNotificationsAllowCommandsAndReconnect",
            "TestWindowsBusinessDisplayKeepsTargetsTimesAndFailureScope",
            "TestWindowsConcurrentAcceptedProgressKeepsNewerResponseAndReportSequence",
            "TestWindowsConfigurationFollowsWhileReportIOIsBlockedAndJoinsCancellation",
            "TestWindowsConfirmedConfigurationDoesNotRewriteProfile",
            "TestWindowsFailedConfigurationChannelWaitsAndCancellationDoesNotWaitForRetry",
            "TestWindowsFailedFetchStillReportsConcurrentlyAcceptedRevocation",
            "TestWindowsNetworkChangeInvalidatesEmptySampleReportAndItsACK",
            "TestWindowsObservationDisplayUsesBusinessOutcomes",
            "TestWindowsPendingPipeAcceptStopsWithContext",
            "TestWindowsProfileWatchTracksReplacementsAndStops",
            "TestWindowsReportBindsCurrentSelectionWithoutLocalSamples",
            "TestWindowsReportCaptureKeepsUnchangedConfirmedLAN",
            "TestWindowsReportCaptureUsesLatestDurablePreference",
            "TestWindowsReportQueueKeepsInflightAndOnlyNewestPendingSnapshot",
            "TestWindowsReportedPreferenceComesFromReopenedDPAPISettings",
            "TestWindowsReportedPreferenceComesFromReopenedDPAPISettings/portable-mixed",
            "TestWindowsReportedPreferenceComesFromReopenedDPAPISettings/portable-tun",
            "TestWindowsReportedPreferenceComesFromReopenedDPAPISettings/installed",
            "TestWindowsReportsOnlyRuntimeTransitions",
            "TestWindowsResourceCompletionInvalidatesPendingReportAndItsACK",
            "TestWindowsRuntimeStatusReaderAllowsAtomicReplaceAndStop",
            "TestWindowsRuntimeStatusReaderReusesOnlyIdenticalValidBytes",
            "TestWindowsStoppedReportReloadsCurrentProtectedIntentAndHasNoRunningProof",
            "TestWindowsStoppedReportRequiresAnAuthenticatedProfile",
        ),
    },
    "mobile": {
        "loom/mobile/loomcore": (
            "TestAndroidDeviceRequestReleasesCallRegardlessOfOutcome",
            "TestAndroidDeviceRequestCancellationDuringCall",
            "TestAndroidReportReservationDoesNotChangeActiveProfileOrPermitStaleWrites",
            "TestOnlyConfigurationWaitSuppressesClientTCPKeepalive",
            "TestAndroidNamedPolicyReusesOnlyUnchangedSource",
            "TestMissingAndroidProjectionCannotPrepareOrAuthorize",
            "TestAndroidCaptureKeepsVerifiedRangesAcrossLocalEdits",
            "TestInternetOnlyActivationUsesTheAuthenticatedProjection",
        ),
    },
    "android-native": {
        "github.com/sagernet/sing-box/experimental/libbox": (
            "TestLoomDNSUsesCapturedLinkAndPrioritizesOnlyMappedRoutes",
            "TestLoomCaptureRequiresExplicitActivation",
            "TestLoomCaptureRangesPreserveExclusionsAndOrder",
            "TestLoomNativeServiceInstallsOnlyTheBoundTable",
        ),
        "github.com/sagernet/sing-box/common/nodeservice": (
            "TestScreenOffDrainsOnlyAdmittedStreams",
            "TestGatewayHeartbeatCarriesReceiverAndBoundsSilentRead",
            "TestGatewayNeedsIndependentTimeoutBeforeSuppressingPing",
            "TestGatewayDetectsOneWayLossAfterAttach",
        ),
        "github.com/sagernet/sing-box/transport/wireguard": (
            "TestOnlyWGNodeAttachmentBoundsUnacknowledgedReplies",
        ),
        "github.com/sagernet/sing-tun": (
            "TestFilteredReaderStopsBeforeDescriptorRelease",
        ),
    },
    "native": {
        "github.com/sagernet/sing-box/common/sourcepool": (
            "TestWGLastBusinessLeaseRemovesActualPeerAndColdBorrowRecreatesIt",
            "TestWGLateCleanupCannotDeleteNewPeerWithSameKey",
        ),
        "github.com/sagernet/sing-box/experimental/clashapi": (
            "TestRangeUpdateChecksNativeHashAndRevision",
            "TestManagedListenerDeltaRejectsForeignOrStaleShapes",
            "TestRangeUpdateRejectsAmbiguousInputWithoutPublication",
            "TestRangeUpdateChecksLengthAndAuthentication",
            "TestRangeUpdateConcurrentWriters",
        ),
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
    "io.github.scisaga.loom.vpn.LoomVpnServicePolicyTest": (
        "captureUsesOnlyTheOrderedNativePrefixes",
    ),
    "io.github.scisaga.loom.BusinessEvidenceTimeTest": (
        "stoppedRowsSkipDeadlinesAndResumeWithTheCurrentTime",
        "noEarlyWakeupForPartialMillisecondsAndNoTimerAfterLeavingThePage",
    ),
    "io.github.scisaga.loom.route.SelectorLoopbackHttpTest": (
        "smallSelectorPutWritesHeaderAndBodyTogetherOnReusedSocket",
        "selectorOperationReusesOneSocketForFreshReadbacksAndClosesItOnRelease",
        "twoReadbacksReconnectAfterTheServerRequestsClosure",
        "cancellationClosesARealBlockedSelectorSocket",
        "startupRetriesOnlyTransientIoAndNeverASelectionConflict",
    ),
    "io.github.scisaga.loom.vpn.RuntimeResourceApplicationTest": (
        "pendingInitialReadbackDoesNotBlockReportOrStopAndCannotPublishForStoppedSession",
        "onlyFirstConfirmedSelectionPublishesConnectedAndLaterMeasurementsKeepItConnected",
        "resourceCompletionCannotReplacePermissionConfirmation",
        "permissionOnlyReadbackUsesTheCurrentJobForOneInstallationAttempt",
    ),
    "io.github.scisaga.loom.enrollment.ManagedProfileStoreTest": (
        "internetOnlyStartReusesCurrentProjectionButChecksProtectedIdentity",
        "websiteOrLocalServiceStartRequiresUnderlayPreparation",
    ),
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
INSTRUMENTED = {
    "io.github.scisaga.loom.route.SelectorOperationInstrumentedTest": (
        "startupPolicyChoiceConfirmsSuccessorBeforeCancelledServerReadIsReleased",
        "blockedNativeReadDoesNotHoldReportOrStopAndCannotCommitAfterStop",
        "committedPutWithLostReadbackDoesNotReportOldConfirmationAndCanRecover",
        "sameViewPublicationDoesNotConfirmAnUnfinishedSelectorOperation",
    ),
    "io.github.scisaga.loom.ConnectionLayoutInstrumentedTest": (
        "fixedExitPathsShowBothDirectionsAndOpenPhoneDetails",
        "screenOffInboundUsesOneAccessibleDeviceSwitch",
        "phoneOneProfileStartsDirectlyAndShowsSelectorWhenThereAreTwo",
        "currentPathDetailsShowEveryServiceInOrderDuringReadbacks",
        "serviceActionsShareTheNameRowAboveThePolicyGroup",
        "tabletPathsExtendThePageAndSwitchesTrackTheRunningProfile",
    ),
    "io.github.scisaga.loom.security.EncryptedWaitReadInstrumentedTest": (
        "observingAnUnchangedRecordCannotSupplyDataOrHideReplacement",
    ),
}


def verify_go(suite, lines):
    expected = GO[suite]
    needed = {(package, test) for package, tests in expected.items() for test in (*tests, None)}
    required = needed.copy()
    started = set()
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
        key = package, test
        if key in required:
            if action == ("start" if test is None else "run"):
                if key in started or (test and (package, None) not in started):
                    failed.add(package)
                started.add(key)
            elif action == "skip":
                failed.add(package)
            elif action == "pass":
                if key not in started or key not in needed or (test and (package, None) not in needed):
                    failed.add(package)
                needed.discard(key)
        if action == "skip" and test and (package, test.split("/")[0]) in required:
            failed.add(package)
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


def verify_instrumented(lines):
    """Read concatenated am instrument -w -r output from the selected guest runs."""
    required = {(group, test) for group, cases in INSTRUMENTED.items() for test in cases}
    pending = required.copy()
    fields = {}
    active = None
    completed = total = 0
    for line in lines:
        line = line.rstrip("\r\n")
        if line.startswith("INSTRUMENTATION_STATUS: "):
            name, _, value = line.removeprefix("INSTRUMENTATION_STATUS: ").partition("=")
            if name in ("class", "test", "numtests", "current", "id"):
                if name in fields:
                    raise ValueError("duplicate instrumentation field")
                fields[name] = value
        elif line.startswith("INSTRUMENTATION_STATUS_CODE: "):
            key = fields.get("class"), fields.get("test")
            code = line.removeprefix("INSTRUMENTATION_STATUS_CODE: ")
            total = total or int(fields.get("numtests", "0"))
            if (fields.get("id") != "AndroidJUnitRunner" or fields.get("numtests") != str(total)
                    or not all(key) or completed >= total or fields.get("current") != str(completed + 1)):
                raise ValueError("malformed instrumentation result")
            if code == "1" and active is None:
                active = key
            elif code == "0" and active == key:
                if key in required and key not in pending:
                    raise ValueError(f"duplicate device test {key}")
                pending.discard(key)
                active = None
                completed += 1
            else:
                raise ValueError(f"missing start, skipped or failed device test {key}")
            fields.clear()
        elif line.startswith("INSTRUMENTATION_CODE:"):
            if line != "INSTRUMENTATION_CODE: -1" or fields or active or not total or completed != total:
                raise ValueError("incomplete instrumentation run")
            completed = total = 0
        elif line.startswith(("INSTRUMENTATION_FAILED", "INSTRUMENTATION_ABORTED")):
            raise ValueError("instrumentation failed")
    if fields or total or pending:
        raise ValueError(f"unfinished instrumentation or missing device passes {sorted(pending)}")
    return len(required)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=(*GO, "android", "instrumented"))
    parser.add_argument("results", nargs="?", type=Path, help="JUnit XML directory, instrumentation output or go test -json log")
    args = parser.parse_args()
    if args.suite == "android":
        if not args.results:
            parser.error("Android requires the test result directory")
        count = verify_android(args.results)
    elif args.suite == "instrumented":
        if not args.results:
            parser.error("instrumented requires AndroidJUnitRunner output")
        with args.results.open(encoding="utf-8") as lines:
            count = verify_instrumented(lines)
    elif args.results:
        with args.results.open("rb") as lines:
            count = verify_go(args.suite, lines)
    else:
        count = verify_go(args.suite, sys.stdin.buffer)
    print(f"{args.suite} verified {count} client regression cases")


if __name__ == "__main__":
    main()
