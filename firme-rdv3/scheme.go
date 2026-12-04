// SPDX-FileCopyrightText: 2026 3mdeb <contact@3mdeb.com>
//
// SPDX-License-Identifier: Apache-2.0

package firme_rdv3

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/veraison/corim/comid"
	"github.com/veraison/ear"
	"github.com/veraison/services/handler"
	"github.com/veraison/services/log"
	"github.com/veraison/services/scheme/firme"
	vts_appraisal "github.com/veraison/services/vts/appraisal"
	"go.uber.org/zap"
)

// Submods of the attestation result.
const (
	// SubmodPlatform appraises the platform token: the RSE, the AP
	// firmware and BL31, which runs the DCE and the fTPM.
	SubmodPlatform = "FIRME_RDV3_PLATFORM"
	// SubmodLaunch appraises the DRTM launch: the fTPM quote of the DRTM
	// PCRs and the event log.
	SubmodLaunch = "FIRME_RDV3_LAUNCH"
)

var Descriptor = handler.SchemeDescriptor{
	Name:          "FIRME_RDV3",
	VersionMajor:  1,
	VersionMinor:  0,
	CorimProfiles: []string{ProfileString},
	EvidenceMediaTypes: []string{
		EvidenceMediaType,
	},
}

type Implementation struct {
	logger *zap.SugaredLogger
}

func NewImplementation() *Implementation {
	return &Implementation{logger: log.Named(Descriptor.Name)}
}

func (o *Implementation) ValidateComid(c *comid.Comid) error {
	return nil // the profile's triples validator checks the triples
}

// GetTrustAnchorIDs returns the environment of the platform's trust anchor:
// the token's implementation ID as the class, its instance ID as the
// instance.
func (o *Implementation) GetTrustAnchorIDs(evidence *vts_appraisal.Evidence) ([]*comid.Environment, error) {
	ev, err := ParseEvidence(evidence.Data)
	if err != nil {
		return nil, handler.BadEvidence(err)
	}
	classID, err := comid.NewBytesClassID(ev.ImplID)
	if err != nil {
		return nil, handler.BadEvidence(err)
	}
	instance, err := comid.NewUEIDInstance(ev.InstanceID)
	if err != nil {
		return nil, handler.BadEvidence(err)
	}
	return []*comid.Environment{{Class: &comid.Class{ClassID: classID}, Instance: instance}}, nil
}

// GetReferenceValueIDs returns the environment of the reference values: the
// class of the trust anchor, the token's implementation ID.
func (o *Implementation) GetReferenceValueIDs(
	trustAnchors []*comid.KeyTriple,
	claims map[string]any,
) ([]*comid.Environment, error) {
	if len(trustAnchors) != 1 {
		return nil, fmt.Errorf("expected 1 trust anchor, found %d", len(trustAnchors))
	}
	return []*comid.Environment{{Class: trustAnchors[0].Environment.Class}}, nil
}

// ExtractClaims returns the claims of the evidence: the evidence itself, for
// AppraiseClaims (claims cross the plugin boundary as CBOR), and a summary.
func (o *Implementation) ExtractClaims(
	evidence *vts_appraisal.Evidence,
	trustAnchors []*comid.KeyTriple,
) (map[string]any, error) {
	ev, err := ParseEvidence(evidence.Data)
	if err != nil {
		return nil, handler.BadEvidence(err)
	}
	return map[string]any{
		"evidence": evidence.Data,
		"platform": platformSummary(ev),
		"launch":   launchSummary(ev),
	}, nil
}

// ValidateEvidenceIntegrity verifies the evidence (Evidence.Verify) with the
// session nonce and the platform's trust anchors.
func (o *Implementation) ValidateEvidenceIntegrity(
	evidence *vts_appraisal.Evidence,
	trustAnchors []*comid.KeyTriple,
	endorsements []*comid.ValueTriple,
) error {
	ta, err := ReadTrustAnchors(trustAnchors)
	if err != nil {
		return fmt.Errorf("trust anchors: %w", err)
	}
	ev, err := ParseEvidence(evidence.Data)
	if err != nil {
		return handler.BadEvidence(err)
	}
	if err := ev.Verify(evidence.Nonce, ta.IAK, ta.EKCA); err != nil {
		return handler.BadEvidence(err)
	}
	if ev.EKCert != nil && ta.EKCA == nil {
		o.logger.Debug("no EK CA in the trust anchor: the EK certificate is not checked")
	}
	o.logger.Debug("platform token, AK binding and quote verified")
	return nil
}

// AppraiseClaims appraises the platform and the launch against the
// reference values.
func (o *Implementation) AppraiseClaims(
	claims map[string]any,
	endorsements []*comid.ValueTriple,
) (*ear.AttestationResult, error) {
	result := handler.CreateAttestationResult(SubmodPlatform)

	raw, ok := claims["evidence"].([]byte)
	if !ok {
		return result, errors.New(`no "evidence" entry in claims`)
	}
	ev, err := ParseEvidence(raw)
	if err != nil {
		return result, handler.BadEvidence(err)
	}
	refs, err := ReadReferences(endorsements)
	if err != nil {
		return result, err
	}

	platform := result.Submods[SubmodPlatform]
	firme.AppraisePlatform(o.logger, platform.TrustVector, ev.Lifecycle, ev.Config,
		ev.BootComponents(), refs.Platform)
	platform.UpdateStatusFromTrustVector()
	platformClaims := platformSummary(ev)
	platform.VeraisonAnnotatedEvidence = &platformClaims

	launch := ear.NewAppraisal()
	launchClaims := o.appraiseLaunch(launch, ev, refs)
	launch.UpdateStatusFromTrustVector()
	launch.VeraisonAnnotatedEvidence = &launchClaims
	result.Submods[SubmodLaunch] = launch

	return result, nil
}

// appraiseLaunch appraises the DRTM launch, whose quote the platform token
// vouches for (the integrity check bound it to the token):
//
//   - instance identity: trustworthy;
//   - executables: contraindicated when the event log does not replay to the
//     quoted PCRs, else approved when the PCR digest matches a reference
//     value, unrecognized when it matches none, no claim without one;
//   - configuration: with an event log and launch event reference values,
//     approved when every configuration event with reference values matches
//     one and each of them occurs, unsupportable otherwise; else no claim.
func (o *Implementation) appraiseLaunch(appraisal *ear.Appraisal, ev *Evidence, refs *References) map[string]any {
	tv := appraisal.TrustVector
	tv.InstanceIdentity = ear.TrustworthyInstanceClaim
	annotated := launchSummary(ev)
	sel := ev.Quote.Selections[0]

	replayed := true
	if ev.Log != nil {
		digest, err := Replay(ev.Log, sel)
		if err != nil || !bytes.Equal(digest, ev.Quote.PCRDigest) {
			o.logger.Debugw("the event log does not replay to the quote", "error", err)
			replayed = false
		}
		annotated["event-log-replays"] = replayed
	}

	switch {
	case !replayed:
		tv.Executables = ear.ContraindicatedRuntimeClaim
	case len(refs.PCRDigests) == 0:
		o.logger.Debug("no PCR digest reference value")
	default:
		tv.Executables = ear.UnrecognizedRuntimeClaim
		for _, d := range refs.PCRDigests {
			if bytes.Equal(d, ev.Quote.PCRDigest) {
				tv.Executables = ear.ApprovedRuntimeClaim
				break
			}
		}
	}

	if ev.Log != nil && len(refs.LaunchEvent) > 0 {
		mismatches := firme.MatchEvents(refs.LaunchEvent, ConfigEvents(ev.Log, sel.Bank))
		if len(mismatches) == 0 {
			tv.Configuration = ear.ApprovedConfigClaim
		} else {
			tv.Configuration = ear.UnsupportableConfigClaim
			annotated["launch-event-mismatches"] = mismatches
		}
	}
	return annotated
}

func platformSummary(ev *Evidence) map[string]any {
	comps := make([]any, 0, len(ev.Components))
	for _, c := range ev.Components {
		comps = append(comps, map[string]any{
			"measurement-type":  c.Type,
			"measurement-value": hex.EncodeToString(c.Value),
			"version":           c.Version,
		})
	}
	return map[string]any{
		"implementation-id": hex.EncodeToString(ev.ImplID),
		"instance-id":       hex.EncodeToString(ev.InstanceID),
		"lifecycle":         firme.LifecycleName(ev.Lifecycle),
		"platform-config":   hex.EncodeToString(ev.Config),
		"sw-components":     comps,
		"profile":           firme.ClaimString(ev.Claims, firme.ClaimProfile),
	}
}

func launchSummary(ev *Evidence) map[string]any {
	sel := ev.Quote.Selections[0]
	pcrs := make([]any, 0, len(sel.PCRs))
	for _, p := range sel.PCRs {
		pcrs = append(pcrs, p)
	}
	out := map[string]any{
		"pcr-bank":         fmt.Sprintf("0x%04x", sel.Bank),
		"pcr-selection":    pcrs,
		"pcr-digest":       hex.EncodeToString(ev.Quote.PCRDigest),
		"firmware-version": fmt.Sprintf("0x%016x", ev.Quote.FirmwareVersion),
		"event-log":        ev.Log != nil,
	}
	if ev.Log != nil {
		var events []any
		for _, e := range ConfigEvents(ev.Log, sel.Bank) {
			events = append(events, map[string]any{
				"name":   e.Description,
				"digest": hex.EncodeToString(e.Digest),
			})
		}
		out["config-events"] = events
	}
	return out
}
