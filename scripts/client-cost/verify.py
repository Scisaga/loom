#!/usr/bin/env python3
"""Require execution of selected client regression tests, even after a branch change."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import sys
from xml.etree import ElementTree

# These names refer to behavioral tests. Replace the reference when replacing
# a test. A renamed, skipped or removed case must not silently turn green.
GO = {
    "shared": {
        "loom/protocol": (
            "TestInternetRangeDomainIndexKeepsOwnersAndExactKeys",
            "TestInternetRangeDomainIndexStorage",
            "TestInternetRangeMatchSpecificityAndEligibility",
            "TestInternetRangeRejectsDuplicateOwnershipAndMissingManifest",
            "TestInternetRangeSelectionUsesEachDevicesOwnFallback",
        ),
        "loom/cmd/loom": (
            "TestAndroidPackagingRequiresExactUpgradeTarget",
        ),
        "loom/internal/clientrelease": (
            "TestAndroidCatalogAdvanceChecksTheApplicationVersion",
        ),
        "loom/internal/clientcomponent": (
            "TestReviewedDataPlaneMatchesRepositoryInputs",
            "TestPublishedReleaseInputsRemainVerifiable",
        ),
        "loom/internal/netx": (
            "TestCertifiedDNSUsesOnlySuppliedUnderlayAndHandlesTruncation",
            "TestCertifiedDNSRejectsOversizedUDPWithoutParsingAPrefix",
            "TestCertifiedDNSNeverFallsBackToHostResolution",
            "TestCertifiedDNSWorkingFamilyRetainsCallerDialBudget",
            "TestCertifiedDNSWorkingFamilyRetainsCallerDialBudget/A",
            "TestCertifiedDNSWorkingFamilyRetainsCallerDialBudget/AAAA",
            "TestCertifiedDNSCancellationClosesAllAttempts",
        ),
        "loom/internal/clientmodel": (
            "TestRoutingMeasurementsKeepTimeAndServiceTargetsIndependent",
            "TestRoutingMeasurementsKeepConflictsAndRejectInvalidInputs",
            "TestFixedInternetComparesBestCompletePathsAgainstOneHop",
            "TestFixedInternetReturnsFromRelayWithFreshEvidenceAndImmediateFailover",
        ),
        "loom/internal/control": (
            "TestInternetRangeDeltaRequiresAnAuthenticatedBaseAndResult",
            "TestDeviceConfigurationWaitRechecksAuthorityAndKeepsAuthenticationProgress",
            "TestDeviceConfigurationWaitRejectsAmbiguousAndUnboundedRequests",
            "TestDeviceConfigurationWaitDoesNotAdvertiseOnAnImmediateRead",
            "TestDeviceConfigurationWaitEndsOnClientDisconnect",
            "TestLocalNetworkIdentityAllocationSurvivesLocalOverlap",
            "TestLocalNetworkFormalAllocationPreservesRetryAfterReportChange",
            "TestNodePortSubmit",
            "TestNodePortSubmitDelayedDeliveryAndReplay",
            "TestNodePortSubmitFailureInvalidatesOldPort",
            "TestNodeServicePortProjectionAcrossRoles",
            "TestDeviceConfigurationWaitConfirmsIntervalsOnlyOnRequest",
            "TestVerifiedRangeTableMatchesNativeCanonicalJSON",
            "TestInternetRangeVotingReusesOnlyVerifiedOriginals",
            "TestRangeWriteCanonicalBytesAndRevalidation",
            "TestRangeRuleArrayBoundsAndAllocations",
            "TestManualInternetRangeCompilation",
            "TestInternetRangePresetImportAndManualEdits",
            "TestInternetRangeDeviceDeliveryAppliesDeltaFromAuthenticatedBase",
            "TestRangeDeliverySkipsOversizedDeltas",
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
            "TestSignedRangeWithdrawalSurvivesMissingContentAndRestart",
            "TestDownloadedRangeRequiresAuthenticatedContent",
            "TestDownloadedRangeRequiresAuthenticatedContent/full",
            "TestDownloadedRangeRequiresAuthenticatedContent/full-with-base",
            "TestDownloadedRangeRequiresAuthenticatedContent/wrong-full",
            "TestDownloadedRangeRequiresAuthenticatedContent/delta",
            "TestDownloadedRangeRequiresAuthenticatedContent/no-base",
            "TestDownloadedRangeRequiresAuthenticatedContent/wrong-base",
            "TestDownloadedRangeRequiresAuthenticatedContent/wrong-result",
            "TestDownloadedRangeRequiresAuthenticatedContent/ambiguous",
            "TestDownloadedRangeRequiresAuthenticatedContent/unmarked",
            "TestDownloadedRangeRequiresAuthenticatedContent/trailing-data",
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
            "TestNodePortPermissionRequiresStableDelivery",
            "TestObservedLocalPrefixEnforcesActualLANConflict",
            "TestLocalNetworkBoundaryRestrictsConflictsAndCapture",
            "TestLocalNetworkBoundaryRestrictsConflictsAndCapture/known_disjoint",
            "TestLocalNetworkBoundaryRestrictsConflictsAndCapture/overlap",
            "TestLocalNetworkBoundaryRestrictsConflictsAndCapture/unknown_readback",
            "TestHY2DNSCanReadAWhileAAAAIsPending",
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
            "TestAndroidRoutingUsesOnlyTheAuthenticatedViewAndPreference",
            "TestAndroidFirstHopProtectedAuthenticationCacheAndOriginalReport",
            "TestAndroidDeviceRequestReleasesCallRegardlessOfOutcome",
            "TestAndroidDeviceRequestCancellationDuringCall",
            "TestAndroidReportReservationDoesNotChangeActiveProfileOrPermitStaleWrites",
            "TestOnlyConfigurationWaitSuppressesClientTCPKeepalive",
            "TestAndroidNamedPolicyReusesOnlyUnchangedSource",
            "TestMissingAndroidProjectionCannotPrepareOrAuthorize",
            "TestAndroidCaptureKeepsVerifiedRangesAcrossLocalEdits",
            "TestAndroidSharesAuthorityAndDerivesOnlyHostRuntime",
            "TestAndroidSniffsOnlyOutsideLiteralLANAccessTCP",
            "TestAndroidReportsConfirmedLANWithoutInternetPolicy",
            "TestAndroidEvaluationUsesCurrentPolicyAndIndependentLAN",
            "TestInternetOnlyActivationUsesTheAuthenticatedProjection",
        ),
    },
    "android-archive": {
        "loom/internal/androidrelease": ("TestAndroidNativeArchiveBinding",),
    },
    "android-native": {
        "github.com/sagernet/sing-quic/hysteria2": (
            "TestLoomStartupSessionClaimOrExpire",
            "TestLoomStartupHandshakeStopsWithSelection",
        ),
        "github.com/sagernet/sing-box/common/sourcepool": (
            "TestLoomOnlyCurrentSelectionOwnsStartupAuthentication",
        ),
        "github.com/sagernet/sing-box/protocol/group": (
            "TestAccessRejectsForeignPolicyEntryExitAndTarget",
            "TestAccessRevocationCommitsBeforeUnmaterializedResourcePreparation",
            "TestSupersededOptimizationCannotOverwritePolicyOrTargetChoice",
        ),
        "github.com/sagernet/sing-box/experimental/libbox": (
            "TestLoomDNSUsesCapturedLinkAndPrioritizesOnlyMappedRoutes",
            "TestLoomCaptureRequiresExplicitActivation",
            "TestLoomCaptureRangesPreserveExclusionsAndOrder",
            "TestLoomNativeServiceInstallsOnlyTheBoundTable",
            "TestLoomMappedCaptureDeliversWholeDatagrams",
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
            "TestQueuedDNSDeliveredOnReaderAttach",
        ),
    },
    "native": {
        "github.com/sagernet/wireguard-go/device": (
            "TestCloseSerializesLateUpBeforeWaitingForIPC",
        ),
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
            "TestPacketsPreserveBoundariesAndPeerAcrossCarrierLoss",
            "TestPacketsDeduplicateReorderedFragments",
            "TestPacketsAcknowledgeFinalDeliveryWithoutFurtherTraffic",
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
            "TestReassembledPacketQueue",
            "TestPacketStreamReadPreservesWholeMessages",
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
    "io.github.scisaga.loom.vpn.TunRoutesTest": (
        "bothFamiliesMustBeReadyInTheSameCheck",
        "aStoppedOrTimedOutTunnelCannotResumeReading",
    ),
    "io.github.scisaga.loom.vpn.LoomVpnServicePolicyTest": (
        "captureUsesOnlyTheOrderedNativePrefixes",
    ),
    "io.github.scisaga.loom.route.SelectorReadbackTest": (
        "appliedRejectCannotCompleteStartupForSelectedInternetPolicy",
        "firstDefaultPathNeedsItsFullPolicyReadbackButNoBusinessSamplesOrOtherCandidates",
        "waitingInternetPreferenceAndIndependentLanDoNotRequireAnInternetPath",
    ),
    "io.github.scisaga.loom.BusinessEvidenceTimeTest": (
        "stoppedRowsSkipDeadlinesAndResumeWithTheCurrentTime",
        "noEarlyWakeupForPartialMillisecondsAndNoTimerAfterLeavingThePage",
    ),
    "io.github.scisaga.loom.route.SelectorTakeoverTest": (
        "liveReviewReadsEachScopeAndRejectsAnIncompleteReply",
        "cancellationDuringLiveReadCannotConfirmThisOrAnotherScope",
        "startupReconcilesOnceButChecksAndReadsBackEveryScope",
        "failedPreparationConflictAndCancellationCannotConfirmAnotherScope",
    ),
    "io.github.scisaga.loom.route.SelectorLoopbackHttpTest": (
        "smallSelectorPutWritesHeaderAndBodyTogetherOnReusedSocket",
        "selectorOperationReusesOneSocketForFreshReadbacksAndClosesItOnRelease",
        "twoReadbacksReconnectAfterTheServerRequestsClosure",
        "cancellationClosesARealBlockedSelectorSocket",
        "startupRetriesOnlyTransientIoAndNeverASelectionConflict",
    ),
    "io.github.scisaga.loom.vpn.RuntimeResourceApplicationTest": (
        "missingNetworkKeepsRequestWithoutPublishingAnActiveProfile",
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
        "repairedRangeStartsImmediatelyOnlyAfterCurrentFileReadback",
        "replacedOrCancelledConnectionCannotStartAfterRangeRepair",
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
        "waitingForReadbackRequiresFreshOwnershipBeforeIO",
        "completeReadOnlyCheckRequiresExactRevisionAndAllExecutionFields",
    ),
}
INSTRUMENTED = {
    "io.github.scisaga.loom.route.SelectorOperationInstrumentedTest": (
        "startupPolicyChoiceConfirmsSuccessorBeforeCancelledServerReadIsReleased",
        "blockedNativeReadDoesNotHoldReportOrStopAndCannotCommitAfterStop",
        "committedPutWithLostReadbackDoesNotReportOldConfirmationAndCanRecover",
        "sameViewPublicationDoesNotConfirmAnUnfinishedSelectorOperation",
        "retainedResourcesTakeOverMissingSelectionAfterNetworkChange",
    ),
    "io.github.scisaga.loom.ConnectionLayoutInstrumentedTest": (
        "fixedExitPathsShowBothDirectionsAndOpenPhoneDetails",
        "screenOffInboundUsesOneAccessibleDeviceSwitch",
        "phoneOneProfileStartsDirectlyAndShowsSelectorWhenThereAreTwo",
        "currentPathDetailsShowEveryServiceInOrderDuringReadbacks",
        "serviceActionsShareTheNameRowAboveThePolicyGroup",
        "tabletPendingSwitchStaysOffAndCancellableWithoutContinuousAnimation",
        "tabletDrawsConfirmedSwitchBeforePathsAndKeepsReopenedPageComplete",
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


def unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate review key {key}")
        result[key] = value
    return result


def device_timer(label, output, raw):
    lines = output.splitlines()
    prefix = "INSTRUMENTATION_RESULT: sample="
    if len(lines) != 2 or not lines[0].startswith(prefix) or lines[1] != "INSTRUMENTATION_CODE: -1":
        raise ValueError(f"{label} incomplete startup measurement")
    row = json.loads(lines[0][len(prefix):], object_pairs_hook=unique)
    if (not isinstance(row, dict) or not {"mode", "error", "digest"} <= row.keys()
            or (row.get("mode") == "early" and not {"networkEvents", "vpnNumber", "attemptTimes", "appUid"} <= row.keys())
            or any(type(row.get(k)) is not int for k in ("t", "vpn", "ui", "start", "dns", "first", "done", "tries", "bytes"))
            or any(k not in raw or type(raw[k]) is not type(v) or raw[k] != v for k, v in row.items())):
        raise ValueError(f"{label} inconsistent device timer")
    return row


def verify_early_packets(sample, lines):
    """Check the isolated dual-stack workload from the first system VPN event.

    The observer filters DNS by the demo name and TCP by the workload's port.
    Both clocks measure time since boot, in microseconds and milliseconds.
    """
    if (sample["mode"] != "early" or sample["verified"] is not True
            or sample["tries"] != 1 or sample["error"] or sample["bytes"] <= 0
            or not 0 < sample["vpn"] <= sample["start"] < sample["ui"]
            or not sample["start"] <= sample["dns"] <= sample["first"] <= sample["done"]):
        raise ValueError("missing early response or failed application attempt")
    questions, answers = {}, set()
    tunnel = None
    syn = False
    for line in lines:
        parts = line.split()
        if len(parts) < 4 or parts[3] not in ("demo", "fake4", "fake6"):
            continue
        stamp, interface, event, target, *fields = parts
        elapsed = int(stamp) // 1000 - sample["t"]
        if not sample["start"] <= elapsed <= sample["done"]:
            raise ValueError("packet outside the recorded request")
        if not re.fullmatch(r"tun[0-9]+", interface) or (tunnel and tunnel != interface):
            raise ValueError("first request left the VPN")
        tunnel = interface
        if target != "demo":
            if (event != "syn" or fields or syn or len(answers) != 2
                    or not sample["dns"] <= elapsed <= sample["first"]):
                raise ValueError("early or repeated TCP connection")
            syn = True
            continue
        if len(fields) != 3 or not re.fullmatch(r"id=[0-9]+", fields[0]) or fields[2] not in ("v=4", "v=6"):
            raise ValueError("invalid DNS packet")
        kind = fields[1]
        if kind not in ("type=1", "type=28") or elapsed > sample["dns"]:
            raise ValueError("unexpected DNS question or timing")
        if event == "query" and kind not in questions:
            questions[kind] = (fields, elapsed)
        elif event == "answer" and kind in questions and kind not in answers:
            request, at = questions[kind]
            if request != fields or elapsed < at:
                raise ValueError("unmatched DNS answer")
            answers.add(kind)
        else:
            raise ValueError("unmatched or repeated DNS packet")
    if not syn:
        raise ValueError("missing first TCP connection")
    return tunnel


def verify_capture_window(sample, lines):
    """Capture must bracket the click and the complete body on the device boot clock."""
    opening = re.fullmatch(r"(\d+) ready pid=[1-9]\d*", lines[0]) if lines else None
    closing = re.fullmatch(r"(\d+) end complete drops=0 carrier_drops=0", lines[-1]) if lines else None
    if (not opening or not closing or int(opening[1]) > sample["t"] * 1000
            or int(closing[1]) < (sample["t"] + sample["done"]) * 1000
            or int(closing[1]) - int(opening[1]) > 35_000_000
            or any(re.match(r"^\d+ (ready|end)\b", line) for line in lines[1:-1])):
        raise ValueError("incomplete or lossy capture window")


def verify_early_network(sample, system, interface):
    """Correlate the observer's VPN with the resolver choice. No callbacks gate the request."""
    events = sample.get("networkEvents")
    net = sample.get("vpnNumber")
    uid = sample.get("appUid")
    attempts = sample.get("attemptTimes")
    if (not isinstance(net, str) or not re.fullmatch(r"[1-9]\d*", net)
            or type(uid) is not int or uid <= 0 or not isinstance(events, list)):
        raise ValueError("missing network observation")
    failures = []
    if (not isinstance(attempts, list) or len(attempts) != 1
            or type(attempts[0]) is not int
            or not sample["t"] + sample["start"] <= attempts[0] <= sample["t"] + sample["dns"]):
        failures.append("missing or repeated application attempt")
    current = [event for event in events if isinstance(event, dict) and event.get("network") == net]
    times = [event.get("at") for event in current]
    if (any(type(at) is not int or at < sample["t"] for at in times) or times != sorted(times)
            or not current or current[0].get("kind") != "available"
            or any(event.get("kind") == "lost" and event["at"] <= sample["t"] + sample["done"] for event in current)
            or not any(event.get("kind") == "capabilities" and event.get("vpn") is True for event in current)
            or not any(event.get("kind") == "link" and isinstance(event.get("iface"), str)
                       and re.fullmatch(r"tun[0-9]+", event["iface"])
                       and (interface is None or event["iface"] == interface)
                       and isinstance(event.get("dns"), list) and event["dns"]
                       and all(isinstance(ip, str) and ip.strip() for ip in event["dns"])
                       and type(event.get("routes")) is int and event["routes"] > 0 for event in current)):
        failures.append("missing matching VPN link properties")

    # GetAddrInfoHandler prints app network, mark, DNS network, mark, UID, flags.
    # Include the sub-millisecond interval hidden by elapsedRealtime() truncation.
    start = (sample["t"] + sample["start"]) * 1000
    end = (sample["t"] + sample["dns"] + 1) * 1000
    lookups = []
    for line in system:
        call = re.match(r"^\s*(\d+)\.(\d{6})\s+.*GetAddrInfoHandler::run: "
                        r"\{\d+ \d+ (\d+) \d+ (\d+) \d+\}", line)
        if not call or int(call[4]) != uid:
            continue
        stamp = int(call[1]) * 1_000_000 + int(call[2])
        if start <= stamp < end:
            lookups.append((stamp, call[3]))
    if not lookups:
        failures.append("missing system lookup")
    elif min(lookups, key=lambda lookup: lookup[0])[1] != net:
        failures.append("first system lookup selected another network")
    if len(lookups) > 1:
        failures.append(f"repeated system lookup ({len(lookups)})")
    if failures:
        raise ValueError(", ".join(failures))


def verify_early_requests(directory, candidate):
    """Check the candidate in the isolated first-request series."""
    if not candidate or not re.fullmatch(r"[a-zA-Z0-9_-]+", candidate):
        raise ValueError("missing or invalid candidate label")
    apk = (directory / (candidate + ".apk.sha")).read_text().split()[0]
    if not re.fullmatch(r"[a-f0-9]{64}", apk):
        raise ValueError("invalid candidate digest")
    series = directory / "series"
    origin = (series / "origin-requests.log").read_text()
    labels = None
    for suffix in ("-ungated.json", "-accepted.json", "-timeline", "-system", "-timer.stdout"):
        found = {p.name.removesuffix(suffix) for p in series.glob("first[0-9]*-" + candidate + suffix)}
        if labels is not None and labels != found:
            raise ValueError("missing early request observations")
        labels = found
    if len(labels) < 4 or labels != {f"first{i}-{candidate}" for i in range(1, len(labels) + 1)}:
        raise ValueError("missing early request samples")
    observed = set(re.findall(r"GET /first-(first[0-9]+-" + re.escape(candidate) + r")(?=[? ])", origin))
    if observed - labels:
        raise ValueError("missing early request samples from origin log")
    previous = -1
    failures = []
    for i in range(1, len(labels) + 1):
        label = f"first{i}-{candidate}"
        raw = json.loads((series / (label + "-ungated.json")).read_bytes(), object_pairs_hook=unique)
        device_timer(label, (series / (label + "-timer.stdout")).read_text(), raw)
        sample = json.loads((series / (label + "-accepted.json")).read_bytes(), object_pairs_hook=unique)
        if (sample["sample"] != label or sample["flavor"] != candidate or sample["apk"] != apk
                or raw["sample"] != label or raw["apk"] != apk or raw["t"] <= previous
                or any(sample.get(k) != v for k, v in raw.items())):
            raise ValueError(f"{label} inconsistent application evidence")
        previous = sample["t"]
        deliveries = re.findall(r"GET /first-" + re.escape(label) + r"(\?\S*)? ", origin)
        if len(deliveries) != 1:
            failures.append(f"{label} expected one origin request, got {len(deliveries)}")
        elif deliveries != ["?try=1"]:
            # DNS can fail before any HTTP request reaches the origin. Count
            # retries separately and still check the remaining observations.
            attempt = re.fullmatch(r"\?try=([1-9][0-9]*)", deliveries[0])
            detail = f"on attempt {attempt[1]}" if attempt else "without a valid attempt number"
            failures.append(f"{label} single origin request {detail}")
        trace = (series / (label + "-timeline")).read_text().splitlines()
        try:
            verify_capture_window(raw, trace)
        except ValueError as error:
            failures.append(f"{label} {error}")
        # A stalled first lookup can eventually produce a single, perfectly
        # paired exchange on the TUN. Keep that delay and all independent
        # observations even when one of the other checks already failed.
        dns_ms = raw["dns"] - raw["start"]
        if dns_ms >= 5_000:
            failures.append(f"{label} DNS waited {dns_ms} ms")
        interface = None
        try:
            interface = verify_early_packets(dict(raw, verified=sample["verified"]), trace)
        except ValueError as error:
            failures.append(f"{label} {error}")
        try:
            with (series / (label + "-system")).open() as system:
                verify_early_network(raw, system, interface)
        except ValueError as error:
            failures.append(f"{label} {error}")
    if failures:
        raise ValueError(", ".join(failures))
    return len(labels)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=(*GO, "android", "instrumented", "android-early"))
    parser.add_argument("--candidate", help="tested APK label for android-early")
    parser.add_argument("results", nargs="?", type=Path, help="JUnit XML directory, instrumentation output or go test -json log")
    args = parser.parse_args()
    if args.suite == "android-early":
        if not args.results or not args.candidate:
            parser.error("android-early requires the run directory and --candidate")
        count = verify_early_requests(args.results, args.candidate)
    elif args.suite == "android":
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
