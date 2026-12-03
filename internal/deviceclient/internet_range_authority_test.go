package deviceclient

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"loom/internal/clientmodel"
	"loom/internal/control"
	"loom/protocol"
)

func TestScopedMigrationPreservesOriginalAndOnlyMapsExplicitFixedChoice(t *testing.T) {
	for _, choice := range []string{"fixed", "auto", "empty"} {
		t.Run(choice, func(t *testing.T) {
			invitation, makeEnvelope := schema3Fixture(t, "linux")
			directory := t.TempDir()
			path, evidence := filepath.Join(directory, "identity"), filepath.Join(directory, "original")
			store, err := OpenForPlatform(path, invitation, "linux")
			if err != nil {
				t.Fatal(err)
			}
			old := makeEnvelope(store.PublicKey(), 7, func(view *control.DeviceView) {
				if choice != "auto" {
					view.Policies[0].ExitScope = &control.PolicyScope{Mode: "none", NodeIDs: []string{}}
				}
				if choice == "empty" {
					alternative := view.Policies[0]
					alternative.ID, alternative.Name = "demo-other-policy", "Demo alternative"
					view.Policies = append([]control.NetworkPolicy{alternative}, view.Policies...)
					view.PolicyIDs = append([]string{alternative.ID}, view.PolicyIDs...)
				}
			})
			if err := store.SaveLKG(old); err != nil {
				t.Fatal(err)
			}
			if choice != "empty" {
				preference := clientmodel.EmptyPreference()
				preference.PolicyID = "demo-policy"
				if err := store.SetPreference(preference); err != nil {
					t.Fatal(err)
				}
			} else if store.Preference().PolicyID != "" {
				t.Fatal("original profile must have no selected Policy")
			}
			if _, err := store.ReserveReportSequence(); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			manifest := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{"+.scoped.example"}}
			empty := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{}}
			scopedDigest, _ := control.InternetRangeDigest(manifest)
			emptyDigest, _ := control.InternetRangeDigest(empty)
			config := invitation.ControlProof.Genesis.Payload.(control.Genesis).ControlConfig
			proof := rangeAuthorityTestCertificate(t, config, control.EmptyInternetRangeFrontier(), "demo-forward-migration", "", scopedDigest)
			replacement := makeEnvelope(store.PublicKey(), 8)
			replacement.RangeProof = &[]control.InternetRangeCertificate{proof}
			replacement.RangeFrontier = new(rangeAuthorityTestPoint(t, proof))
			replacement.View.Services[0].RestrictToProbeTargets = nil
			replacement.View.Services = append([]control.Service{{ID: "demo-default", Name: "Demo Internet", Kind: "internet"}}, replacement.View.Services...)
			replacement.View.InternetRanges = &[]control.InternetRangeReference{{ServiceID: "demo-default", Digest: emptyDigest}, {ServiceID: "demo-service", Digest: scopedDigest}}
			fixed := replacement.View.Policies[0]
			fixed.ExitScope = &control.PolicyScope{Mode: "none", NodeIDs: []string{}}
			fallback := fixed
			fallback.ID, fallback.Name, fallback.ServiceID = "demo-default-policy", "Demo fallback", "demo-default"
			replacement.View.Policies = []control.NetworkPolicy{fallback, fixed}
			replacement.View.PolicyIDs = []string{fallback.ID, fixed.ID}
			replacement = signRangeAuthorityTestView(t, replacement)

			if _, err := MigratePolicySelectionFile(path, evidence, replacement, nil, nil); !errors.Is(err, ErrInternetRangeContentUnavailable) {
				t.Fatal("forward migration applied without its range contents", err)
			}
			if original, _ := os.ReadFile(path); !bytes.Equal(original, before) {
				t.Fatal("incomplete migration changed the authoritative identity bytes")
			}
			delivery := control.DeviceRangeDelivery{Schema: 3, Configuration: replacement, Manifests: map[string]protocol.InternetRangeManifest{scopedDigest: manifest, emptyDigest: empty}}
			body, err := control.CanonicalEncode(delivery)
			if err != nil {
				t.Fatal(err)
			}
			verified, bundled, err := ReadPolicySelectionReplacement(body)
			if err != nil || bundled == nil {
				t.Fatal("protected migration import did not recover its exact signed delivery", err)
			}
			if err := store.InternetRangeFiles().StageDelivery(*bundled); err != nil {
				t.Fatal(err)
			}
			migrated, err := MigratePolicySelectionFile(path, evidence, verified, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]string{}
			if choice == "fixed" {
				want = map[string]string{"demo-default": fallback.ID, "demo-service": fixed.ID}
			}
			if !reflect.DeepEqual(*migrated.ServicePolicyIDs, want) || len(*migrated.EnabledInternetServiceIDs) != len(want) {
				t.Fatal("migration changed or inferred an unconfirmed user choice", choice, migrated)
			}
			reopened, err := Load(path)
			if err != nil || !fixedIdentityEqual(reopened.state, store.state) || reopened.state.ReportSequence != 1 || reopened.state.HighWater[0].Sequence != 8 || !reflect.DeepEqual(reopened.LKG(), &replacement) {
				t.Fatal("migration did not preserve identity and advance authenticated position", err)
			}
			if saved, _ := os.ReadFile(evidence); !bytes.Equal(saved, before) {
				t.Fatal("migration changed its original evidence")
			}
			if _, err := MigratePolicySelectionFile(path, evidence, verified, nil, nil); err != nil {
				t.Fatal("the same delivery did not resume safely", err)
			}
		})
	}
}

func TestSignedRangeWithdrawalSurvivesMissingContentAndRestart(t *testing.T) {
	invitation, makeEnvelope := schema3Fixture(t, "linux")
	path := filepath.Join(t.TempDir(), "identity")
	store, err := OpenForPlatform(path, invitation, "linux")
	if err != nil {
		t.Fatal(err)
	}
	first := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{"one.example:443", "two.example:443"}}
	second := protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{"one.example:443"}}
	firstDigest, _ := control.InternetRangeDigest(first)
	secondDigest, _ := control.InternetRangeDigest(second)
	config := invitation.ControlProof.Genesis.Payload.(control.Genesis).ControlConfig
	firstProof := rangeAuthorityTestCertificate(t, config, control.EmptyInternetRangeFrontier(), "demo-first-range", "", firstDigest)
	firstPoint := rangeAuthorityTestPoint(t, firstProof)
	secondProof := rangeAuthorityTestCertificate(t, config, firstPoint, "demo-withdraw-target", firstDigest, secondDigest)
	makeScoped := func(sequence uint64, proofs ...control.InternetRangeCertificate) control.DeviceViewEnvelope {
		envelope := makeEnvelope(store.PublicKey(), sequence)
		envelope.RangeFrontier = new(rangeAuthorityTestPoint(t, proofs[len(proofs)-1]))
		envelope.RangeProof = &proofs
		envelope.View.Services[0].RestrictToProbeTargets = nil
		envelope.View.Policies[0].ExitScope = &control.PolicyScope{Mode: "none", NodeIDs: []string{}}
		envelope.View.InternetRanges = &[]control.InternetRangeReference{{ServiceID: "demo-service", Digest: proofs[len(proofs)-1].Proposal.Services[0].AfterDigest}}
		return signRangeAuthorityTestView(t, envelope)
	}
	old := makeScoped(7, firstProof)
	if err := store.InternetRangeFiles().SaveInternetRange(firstDigest, first); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveLKG(old); err != nil {
		t.Fatal("could not persist initial complete authority", err)
	}
	if sequence, err := store.ReserveReportSequence(); err != nil || sequence != 1 {
		t.Fatal("could not persist initial report position", err)
	}
	extra := makeScoped(8, firstProof)
	emptyDigest, _ := control.InternetRangeDigest(protocol.InternetRangeManifest{Schema: 3, Rules: []protocol.InternetRule{}})
	extra.View.Services = append([]control.Service{{ID: "demo-added", Kind: "internet", Name: "Demo new service"}}, extra.View.Services...)
	extra.View.InternetRanges = new(append([]control.InternetRangeReference{{ServiceID: "demo-added", Digest: emptyDigest}}, (*extra.View.InternetRanges)...))
	extra = signRangeAuthorityTestView(t, extra)
	if changed, err := store.SaveRangeAuthority(extra); err != nil || changed || store.LKG().Signature != old.Signature {
		t.Fatal("unrelated missing content discarded a still-authorized complete configuration", err)
	}
	revoked := makeScoped(9, firstProof, secondProof)
	if err := store.SaveLKG(revoked); !errors.Is(err, ErrInternetRangeContentUnavailable) {
		t.Fatal("ordinary application accepted the missing manifest", err)
	}
	if changed, err := store.SaveRangeAuthority(revoked); err != nil || !changed {
		t.Fatal("authenticated withdrawal was lost on content failure", err)
	}
	reopened, err := Load(path)
	if err != nil || !reflect.DeepEqual(reopened.LKG(), &revoked) || reopened.state.ReportSequence != 1 {
		t.Fatal("withdrawal or exact report position was lost after restart", err)
	}
	if _, err := reopened.InternetRangeFiles().Content(reopened.LKG().View); !errors.Is(err, ErrInternetRangeContentUnavailable) {
		t.Fatal("missing content activated as an empty range", err)
	}
	if err := reopened.SaveLKG(old); err == nil {
		t.Fatal("older complete permissions were restored after restart")
	}
	if err := reopened.InternetRangeFiles().SaveInternetRange(secondDigest, second); err != nil {
		t.Fatal(err)
	}
	if err := reopened.SaveLKG(revoked); err != nil {
		t.Fatal("exact content did not repair the current authority", err)
	}
	content, err := reopened.InternetRangeFiles().Content(reopened.LKG().View)
	if err != nil || !reflect.DeepEqual(content[secondDigest], second) {
		t.Fatal("repair used the older manifest", err)
	}
}

func rangeAuthorityTestCertificate(t *testing.T, config control.ControlConfig, previous control.InternetRangeFrontier, request, before, after string) control.InternetRangeCertificate {
	t.Helper()
	table, err := control.ConfigID(config)
	if err != nil {
		t.Fatal(err)
	}
	position := control.InternetRangePosition{NetworkID: config.NetworkID, ControlConfigID: table, Sequence: previous.Sequence + 1, PreviousDigest: previous.Digest}
	proposal := control.InternetRangeProposal{Schema: 3, Position: position, RequestID: request, ChangesDigest: after,
		Services: []control.InternetRangeServiceChange{{ServiceID: "demo-service", ReviewedMaterialIDs: []string{}, BeforeDigest: before, AfterDigest: after}}}
	digest, err := proposal.Digest()
	if err != nil {
		t.Fatal(err)
	}
	round := control.ControlRound{Counter: 1, ProposerControlID: config.Members[0].ControlID}
	proof := control.InternetRangeCertificate{Proposal: proposal, Round: round}
	for i, suffix := range []string{"a", "b"} {
		vote := control.InternetRangeVoteBody{Schema: 3, Position: position, Round: round, ProposalDigest: digest, VoterControlID: config.Members[i].ControlID}
		body, err := control.CanonicalEncode(vote)
		if err != nil {
			t.Fatal(err)
		}
		seed := sha256.Sum256([]byte("demo-device-control-" + suffix))
		key := ed25519.NewKeyFromSeed(seed[:])
		signature := ed25519.Sign(key, append([]byte("loom-internet-range-vote-v3\x00"), body...))
		proof.Votes = append(proof.Votes, control.InternetRangeVote{Body: vote, Signature: base64.RawURLEncoding.EncodeToString(signature)})
	}
	return proof
}

func rangeAuthorityTestPoint(t *testing.T, proof control.InternetRangeCertificate) control.InternetRangeFrontier {
	t.Helper()
	digest, err := proof.Proposal.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return control.InternetRangeFrontier{Sequence: proof.Proposal.Position.Sequence, Digest: digest}
}

func signRangeAuthorityTestView(t *testing.T, envelope control.DeviceViewEnvelope) control.DeviceViewEnvelope {
	t.Helper()
	seed := sha256.Sum256([]byte("demo-device-control-b"))
	signed, err := control.SignDeviceViewEnvelope(envelope, ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	return signed
}
