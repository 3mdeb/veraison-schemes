// SPDX-FileCopyrightText: 2026 3mdeb <contact@3mdeb.com>
//
// SPDX-License-Identifier: Apache-2.0

package firme_rdv3

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"fmt"

	cose "github.com/veraison/go-cose"
	"github.com/veraison/services/scheme/firme"
)

// The evidence is a CBOR CMW collection of the records below: what
// drtm-poc's guest/firme-tpm-evidence.sh evidence writes, for one nonce.
const (
	CollectionType = "tag:3mdeb.com,2026:firme-rdv3#1.0.0"

	LabelToken    = "token"
	LabelQuote    = "quote"
	LabelQuoteSig = "quote-sig"
	LabelAKPub    = "ak-pub"
	LabelEKPub    = "ek-pub"
	LabelEKCert   = "ek-cert"
	LabelEventLog = "event-log"

	// The FIRME platform token (FIRME_ATTEST_PAT_GET), a CCA platform token.
	TypeToken = `application/eat+cwt; eat_profile="tag:arm.com,2023:cca_platform#1.0.0"`
	// The TPMS_ATTEST of a TPM2_Quote (tpm2_quote -m).
	TypeQuote = "application/vnd.tcg.tpms-attest"
	// Its TPMT_SIGNATURE (tpm2_quote -s).
	TypeSignature = "application/vnd.tcg.tpmt-signature"
	// A TPM2B_PUBLIC (tpm2_readpublic -o, tpm2_createek -u).
	TypePublic = "application/vnd.tcg.tpm2b-public"
	// The EK certificate, DER.
	TypeCert = "application/pkix-cert"
	// The Arm DRTM event log, a TCG crypto-agile log.
	TypeEventLog = "application/vnd.arm.drtm-event-log"
)

// Software types of the platform token's components that measure the fTPM's
// keys (TF-A rdv3_bl31_setup.c). They bind the keys of this boot and are no
// reference values: the keys change with the fTPM's endorsement seed, which
// is random on every boot without a platform seed.
const (
	SWTypeEK = "FTPM_EK"
	SWTypeAK = "FTPM_AK"
)

var collectionItems = []firme.CollectionItem{
	{Label: LabelToken, MediaType: TypeToken},
	{Label: LabelQuote, MediaType: TypeQuote},
	{Label: LabelQuoteSig, MediaType: TypeSignature},
	{Label: LabelAKPub, MediaType: TypePublic},
	{Label: LabelEKPub, MediaType: TypePublic},
	{Label: LabelEKCert, MediaType: TypeCert, Optional: true},
	{Label: LabelEventLog, MediaType: TypeEventLog, Optional: true},
}

// EvidenceMediaType is the media type of the evidence.
var EvidenceMediaType = firme.CollectionMediaType(CollectionType)

// Evidence is the decoded evidence. Nothing in it is verified until Verify.
type Evidence struct {
	Records map[string][]byte

	Sign1      *cose.Sign1Message
	Claims     map[int64]any
	ImplID     []byte
	InstanceID []byte
	Config     []byte
	Lifecycle  uint64
	Components []firme.SWComponent

	Quote     *Quote
	Signature *Signature
	AK        *Public
	EK        *Public
	EKCert    *x509.Certificate
	Log       *firme.EventLog
}

// ParseEvidence decodes the collection and its records.
func ParseEvidence(data []byte) (*Evidence, error) {
	records, err := firme.UnpackCollection(data, CollectionType, collectionItems)
	if err != nil {
		return nil, err
	}
	ev := &Evidence{Records: records}

	if ev.Sign1, ev.Claims, err = firme.DecodeSign1(records[LabelToken], "platform"); err != nil {
		return nil, err
	}
	if ev.ImplID, err = firme.ClaimBytes(ev.Claims, firme.ClaimImplID, "platform"); err != nil {
		return nil, err
	}
	if ev.InstanceID, err = firme.ClaimBytes(ev.Claims, firme.ClaimInstanceID, "platform"); err != nil {
		return nil, err
	}
	if ev.Config, err = firme.ClaimBytes(ev.Claims, firme.ClaimPlatformConfig, "platform"); err != nil {
		return nil, err
	}
	lifecycle, ok := firme.ClaimInt(ev.Claims, firme.ClaimLifecycle)
	if !ok || lifecycle < 0 {
		return nil, errors.New("platform token: no security lifecycle (claim 2395)")
	}
	ev.Lifecycle = uint64(lifecycle)
	if ev.Components, err = firme.DecodeSWComponents(ev.Claims[firme.ClaimSWComponents]); err != nil {
		return nil, err
	}

	if ev.Quote, err = ParseQuote(records[LabelQuote]); err != nil {
		return nil, err
	}
	if len(ev.Quote.Selections) != 1 {
		return nil, fmt.Errorf("quote selects %d PCR banks, the scheme takes one", len(ev.Quote.Selections))
	}
	if ev.Signature, err = ParseSignature(records[LabelQuoteSig]); err != nil {
		return nil, err
	}
	if ev.AK, err = ParsePublic(records[LabelAKPub], "ak-pub"); err != nil {
		return nil, err
	}
	if ev.EK, err = ParsePublic(records[LabelEKPub], "ek-pub"); err != nil {
		return nil, err
	}
	if raw, ok := records[LabelEKCert]; ok {
		if ev.EKCert, err = x509.ParseCertificate(raw); err != nil {
			return nil, fmt.Errorf("ek-cert is not an X.509 certificate: %w", err)
		}
	}
	if raw, ok := records[LabelEventLog]; ok {
		if ev.Log, err = firme.ParseEventLog(raw); err != nil {
			return nil, err
		}
	}
	return ev, nil
}

// componentsOf returns the token's software components of a type.
func (ev *Evidence) componentsOf(swType string) []firme.SWComponent {
	var out []firme.SWComponent
	for _, c := range ev.Components {
		if c.Type == swType {
			out = append(out, c)
		}
	}
	return out
}

// BootComponents returns the token's software components but those of the
// fTPM's keys: the ones that reference values hold.
func (ev *Evidence) BootComponents() []firme.SWComponent {
	var out []firme.SWComponent
	for _, c := range ev.Components {
		if c.Type != SWTypeEK && c.Type != SWTypeAK {
			out = append(out, c)
		}
	}
	return out
}

// checkKeyBinding checks that the token has one software component of the
// type and that it measures the key.
func (ev *Evidence) checkKeyBinding(swType string, key *Public, what string) error {
	comps := ev.componentsOf(swType)
	if len(comps) != 1 {
		return fmt.Errorf("platform token has %d %s software components, expected 1: "+
			"the firmware does not bind the %s to the platform", len(comps), swType, what)
	}
	if !bytes.Equal(comps[0].Value, SlotMeasurement(key)) {
		return fmt.Errorf("platform token %s does not measure the %s of the evidence", swType, what)
	}
	return nil
}

// Verify checks the evidence against the nonce and the trust anchors: the
// IAK, and the CA of the EK certificate when there is one.
//
//   - the platform token's signature verifies with the IAK;
//   - its challenge is SHA-384(quote || signature): the token vouches for
//     this quote;
//   - its FTPM_AK component measures the AK, a restricted signing key, so
//     the AK is the fTPM's, made by the firmware on this boot, and its
//     FTPM_EK component measures the EK;
//   - the quote is the TPM's (TPM_GENERATED_VALUE), its signature verifies
//     with the AK and it carries the nonce;
//   - with an EK certificate and an EK CA, the certificate is the CA's and
//     certifies the EK.
func (ev *Evidence) Verify(nonce []byte, iak *ecdsa.PublicKey, ekCA *x509.Certificate) error {
	if err := firme.VerifySign1(ev.Sign1, iak, "platform"); err != nil {
		return err
	}
	challenge, err := firme.ClaimBytes(ev.Claims, firme.ClaimNonce, "platform")
	if err != nil {
		return err
	}
	if !bytes.Equal(challenge, PATChallenge(ev.Records[LabelQuote], ev.Records[LabelQuoteSig])) {
		return errors.New("platform token challenge is not SHA-384(quote || signature): " +
			"the token does not vouch for this quote")
	}

	if !ev.AK.IsRestrictedSigningKey() {
		return errors.New("the AK is not a fixedTPM restricted signing key")
	}
	if err := ev.checkKeyBinding(SWTypeAK, ev.AK, "AK"); err != nil {
		return err
	}
	if err := ev.checkKeyBinding(SWTypeEK, ev.EK, "EK"); err != nil {
		return err
	}

	if err := VerifyQuote(ev.Records[LabelQuote], ev.Signature, ev.AK); err != nil {
		return err
	}
	if !bytes.Equal(ev.Quote.ExtraData, nonce) {
		return fmt.Errorf("freshness: the quote carries %x, not the session nonce %x",
			ev.Quote.ExtraData, nonce)
	}

	if ev.EKCert != nil && ekCA != nil {
		if err := ev.EKCert.CheckSignatureFrom(ekCA); err != nil {
			return fmt.Errorf("the EK certificate is not the EK CA's: %w", err)
		}
		certKey, ok := ev.EKCert.PublicKey.(*ecdsa.PublicKey)
		if !ok || !certKey.Equal(ev.EK.Key) {
			return errors.New("the EK certificate does not certify the EK of the evidence")
		}
	}
	return nil
}

// Arm DRTM event types (DEN0113, Table 19) by name, for the launch events of
// the reference values: the DCE's events have no description of their own.
var armEventNames = map[uint32]string{
	firme.EvtypeArmBase + 1:  "PCR_SCHEMA",
	firme.EvtypeArmBase + 2:  "DCE",
	firme.EvtypeArmBase + 3:  "DCE_PUBKEY",
	firme.EvtypeArmBase + 4:  "DLME",
	firme.EvtypeArmBase + 5:  "DLME_EP",
	firme.EvtypeArmBase + 6:  "DEBUG_CONFIG",
	firme.EvtypeArmBase + 7:  "NONSECURE_CONFIG",
	firme.EvtypeArmBase + 8:  "DCE_SECONDARY",
	firme.EvtypeArmBase + 9:  "TZFW",
	firme.EvtypeArmBase + 10: "SEPARATOR",
}

// configEvents are the DCE's events that describe the launch's configuration
// rather than the code it runs.
var configEvents = map[uint32]bool{
	firme.EvtypeArmBase + 6: true, // DEBUG_CONFIG
	firme.EvtypeArmBase + 7: true, // NONSECURE_CONFIG
}

// EventName returns the name of an event in the reference values: the Arm
// event type's name for the DCE's events, the description (Linux Secure
// Launch's event names, CMDLINE, initrd, ...) for the kernel's.
func EventName(ev firme.Event) string {
	if name, ok := armEventNames[ev.Type]; ok {
		return name
	}
	return ev.Description()
}

// ConfigEvents returns the events of the launch's configuration with a
// digest of the bank, by name: the DCE's configuration events and every
// kernel event.
func ConfigEvents(log *firme.EventLog, bank uint16) []firme.LogEvent {
	var out []firme.LogEvent
	for _, ev := range log.DCEEvents() {
		if d, ok := ev.Digests[bank]; ok && configEvents[ev.Type] {
			out = append(out, firme.LogEvent{Description: EventName(ev), Digest: d})
		}
	}
	return append(out, log.KernelLogEvents(bank)...)
}

// Replay returns the PCR digest of the quote's selection that the log gives:
// each selected PCR folded from zero with the log's events of that PCR, in
// the bank, then hashed together in PCR order, as TPM2_Quote's pcrDigest.
func Replay(log *firme.EventLog, sel PCRSelection) ([]byte, error) {
	h, err := tpmHash(sel.Bank)
	if err != nil {
		return nil, err
	}
	digest := h.New()
	for _, pcr := range sel.PCRs {
		var events []firme.Event
		for _, ev := range log.AllEvents() {
			if int(ev.PCR) == pcr {
				events = append(events, ev)
			}
		}
		digests, err := firme.DigestsOf(events, sel.Bank)
		if err != nil {
			return nil, err
		}
		digest.Write(firme.Fold(h.New, h.Size(), digests))
	}
	return digest.Sum(nil), nil
}
