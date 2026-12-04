// SPDX-FileCopyrightText: 2026 3mdeb <contact@3mdeb.com>
//
// SPDX-License-Identifier: Apache-2.0

package firme_rdv3

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/corim/comid"
	"github.com/veraison/ear"
	cose "github.com/veraison/go-cose"
	"github.com/veraison/services/scheme/firme"
	vts_appraisal "github.com/veraison/services/vts/appraisal"
)

// makeCollection returns the evidence collection of the records, by label.
func makeCollection(t *testing.T, records map[string][]byte) []byte {
	types := map[string]string{}
	for _, item := range collectionItems {
		types[item.Label] = item.MediaType
	}
	bundle := map[string]any{"__cmwc_t": CollectionType}
	for label, value := range records {
		bundle[label] = []any{types[label], value}
	}
	data, err := cbor.Marshal(bundle)
	require.NoError(t, err)
	return data
}

// ---------------------------------------------------------------------------
// Evidence of the RD-V3 FVP (testdata/fvp/README.md)

func readFVP(t *testing.T, name string) []byte {
	data, err := os.ReadFile(filepath.Join("testdata", "fvp", name))
	require.NoError(t, err)
	return data
}

func readPEM(t *testing.T, name string) []byte {
	block, _ := pem.Decode(readFVP(t, name))
	require.NotNil(t, block, name)
	return block.Bytes
}

func fvpEvidence(t *testing.T) *Evidence {
	ev, err := ParseEvidence(makeCollection(t, map[string][]byte{
		LabelToken:    readFVP(t, "pat.cbor"),
		LabelQuote:    readFVP(t, "quote.msg"),
		LabelQuoteSig: readFVP(t, "quote.sig"),
		LabelAKPub:    readFVP(t, "ak.pub"),
		LabelEKPub:    readFVP(t, "ek.pub"),
		LabelEKCert:   readFVP(t, "ek.crt"),
		LabelEventLog: readFVP(t, "drtm-event-log.bin"),
	}))
	require.NoError(t, err)
	return ev
}

func TestFVPEvidence(t *testing.T) {
	ev := fvpEvidence(t)

	key, err := x509.ParsePKIXPublicKey(readPEM(t, "iak.pem"))
	require.NoError(t, err)
	iak := key.(*ecdsa.PublicKey)
	require.NoError(t, firme.VerifySign1(ev.Sign1, iak, "platform"))

	challenge, err := firme.ClaimBytes(ev.Claims, firme.ClaimNonce, "platform")
	require.NoError(t, err)
	assert.Equal(t, challenge, PATChallenge(readFVP(t, "quote.msg"), readFVP(t, "quote.sig")))

	assert.True(t, ev.AK.IsRestrictedSigningKey())
	assert.False(t, ev.EK.IsRestrictedSigningKey(), "the EK decrypts")
	require.NoError(t, VerifyQuote(readFVP(t, "quote.msg"), ev.Signature, ev.AK))
	assert.Equal(t, readFVP(t, "nonce.bin"), ev.Quote.ExtraData)
	assert.Equal(t, []int{17, 18}, ev.Quote.Selections[0].PCRs)

	digest, err := Replay(ev.Log, ev.Quote.Selections[0])
	require.NoError(t, err)
	assert.Equal(t, ev.Quote.PCRDigest, digest, "the kernel's log replays to the quote")

	ca, err := x509.ParseCertificate(readPEM(t, "ek-ca.crt"))
	require.NoError(t, err)
	require.NoError(t, ev.EKCert.CheckSignatureFrom(ca))
	assert.True(t, ev.EKCert.PublicKey.(*ecdsa.PublicKey).Equal(ev.EK.Key))

	names := []string{}
	for _, e := range ConfigEvents(ev.Log, firme.TPMAlgSHA384) {
		names = append(names, e.Description)
	}
	assert.Equal(t, []string{"DEBUG_CONFIG", "NONSECURE_CONFIG"}, names)

	// Firmware without TF-A 0037/0038: nothing binds the AK
	err = ev.Verify(readFVP(t, "nonce.bin"), iak, ca)
	assert.ErrorContains(t, err, "FTPM_AK")
}

// ---------------------------------------------------------------------------
// Synthetic evidence

type logEvent struct {
	pcr  uint32
	typ  uint32
	data string
}

var launchEvents = []logEvent{
	{17, firme.EvtypeArmBase + 2, "DCE"},
	{17, firme.EvtypeArmBase + 10, "ARM_DRTM"},
	{18, firme.EvtypeArmBase + 6, "\x01"},
	{18, firme.EvtypeArmBase + 7, "\x01"},
	{18, firme.EvtypeArmBase + 4, "DLME"},
	{18, firme.EvtypeArmBase + 10, "ARM_DRTM"},
}

func eventDigest(e logEvent) []byte {
	d := sha512.Sum384([]byte(fmt.Sprintf("%d/%s", e.typ, e.data)))
	return d[:]
}

// buildLog returns a crypto-agile event log of the events with SHA-384
// digests.
func buildLog(events []logEvent) []byte {
	le := binary.LittleEndian
	var spec bytes.Buffer
	spec.WriteString("Spec ID Event03\x00")
	spec.Write(make([]byte, 8))
	_ = binary.Write(&spec, le, uint32(1))
	_ = binary.Write(&spec, le, uint16(firme.TPMAlgSHA384))
	_ = binary.Write(&spec, le, uint16(48))
	spec.WriteByte(0)

	var out bytes.Buffer
	_ = binary.Write(&out, le, uint32(0))
	_ = binary.Write(&out, le, uint32(firme.EvNoAction))
	out.Write(make([]byte, 20))
	_ = binary.Write(&out, le, uint32(spec.Len()))
	out.Write(spec.Bytes())
	for _, e := range events {
		_ = binary.Write(&out, le, e.pcr)
		_ = binary.Write(&out, le, e.typ)
		_ = binary.Write(&out, le, uint32(1))
		_ = binary.Write(&out, le, uint16(firme.TPMAlgSHA384))
		out.Write(eventDigest(e))
		_ = binary.Write(&out, le, uint32(len(e.data)))
		out.WriteString(e.data)
	}
	return out.Bytes()
}

func u16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func tpm2b(b []byte) []byte {
	return append(u16(uint16(len(b))), b...)
}

func pad48(n *big.Int) []byte {
	return n.FillBytes(make([]byte, 48))
}

// tpmPublic returns the TPM2B_PUBLIC of an ECC P-384 key.
func tpmPublic(key *ecdsa.PublicKey, attributes uint32, scheme uint16) []byte {
	var area []byte
	area = append(area, u16(tpmAlgECC)...)
	area = append(area, u16(tpmAlgSHA384)...)
	area = append(area, u32(attributes)...)
	area = append(area, tpm2b(nil)...)
	area = append(area, u16(tpmAlgNull)...) // symmetric
	area = append(area, u16(scheme)...)
	if scheme != tpmAlgNull {
		area = append(area, u16(tpmAlgSHA384)...)
	}
	area = append(area, u16(tpmECCNistP384)...)
	area = append(area, u16(tpmAlgNull)...) // kdf
	area = append(area, tpm2b(pad48(key.X))...)
	area = append(area, tpm2b(pad48(key.Y))...)
	return tpm2b(area)
}

func tpmQuote(nonce, pcrDigest []byte) []byte {
	var q []byte
	q = append(q, u32(tpmGeneratedValue)...)
	q = append(q, u16(tpmSTAttestQuote)...)
	q = append(q, tpm2b([]byte("signer"))...)
	q = append(q, tpm2b(nonce)...)
	q = append(q, make([]byte, 17)...)
	q = append(q, make([]byte, 8)...)
	q = append(q, u32(1)...)
	q = append(q, u16(tpmAlgSHA384)...)
	q = append(q, 3, 0x00, 0x00, 0x06) // PCRs 17 and 18
	return append(q, tpm2b(pcrDigest)...)
}

func tpmSign(t *testing.T, key *ecdsa.PrivateKey, msg []byte) []byte {
	d := sha512.Sum384(msg)
	r, s, err := ecdsa.Sign(rand.Reader, key, d[:])
	require.NoError(t, err)
	var sig []byte
	sig = append(sig, u16(tpmAlgECDSA)...)
	sig = append(sig, u16(tpmAlgSHA384)...)
	sig = append(sig, tpm2b(r.Bytes())...)
	return append(sig, tpm2b(s.Bytes())...)
}

type fixture struct {
	iak, ak, ek *ecdsa.PrivateKey
	nonce       []byte
	implID      []byte
	instanceID  []byte
	config      []byte
	bl2         []byte
	log         []byte
	quote       []byte
	quoteSig    []byte
	akPub       []byte
	ekPub       []byte
	// akComponent overrides the FTPM_AK measurement
	akComponent []byte
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{
		nonce:      bytes.Repeat([]byte{0x5a}, 48),
		implID:     bytes.Repeat([]byte{0xaa}, 32),
		instanceID: append([]byte{0x01}, bytes.Repeat([]byte{0x11}, 32)...),
		config:     []byte{0xef, 0xbe, 0xad, 0xde},
		bl2:        bytes.Repeat([]byte{0x22}, 32),
		log:        buildLog(launchEvents),
	}
	var err error
	for _, k := range []**ecdsa.PrivateKey{&f.iak, &f.ak, &f.ek} {
		*k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
	}
	f.akPub = tpmPublic(&f.ak.PublicKey,
		tpmaFixedTPM|tpmaFixedParent|0x20|0x40|tpmaRestricted|tpmaSign, tpmAlgECDSA)
	f.ekPub = tpmPublic(&f.ek.PublicKey,
		tpmaFixedTPM|tpmaFixedParent|0x20|0x80|tpmaRestricted|tpmaDecrypt, tpmAlgNull)
	return f
}

// evidence returns the collection, with the log unless noLog.
func (f *fixture) evidence(t *testing.T, log []byte, noLog bool) []byte {
	parsed, err := firme.ParseEventLog(f.log)
	require.NoError(t, err)
	pcrDigest, err := Replay(parsed, PCRSelection{Bank: tpmAlgSHA384, PCRs: []int{17, 18}})
	require.NoError(t, err)
	f.quote = tpmQuote(f.nonce, pcrDigest)
	f.quoteSig = tpmSign(t, f.ak, f.quote)

	ak, err := ParsePublic(f.akPub, "ak")
	require.NoError(t, err)
	ek, err := ParsePublic(f.ekPub, "ek")
	require.NoError(t, err)
	akComponent := SlotMeasurement(ak)
	if f.akComponent != nil {
		akComponent = f.akComponent
	}
	claims := map[int64]any{
		firme.ClaimNonce:          PATChallenge(f.quote, f.quoteSig),
		firme.ClaimInstanceID:     f.instanceID,
		firme.ClaimImplID:         f.implID,
		firme.ClaimLifecycle:      0x3000,
		firme.ClaimPlatformConfig: f.config,
		firme.ClaimProfile:        "tag:arm.com,2023:cca_platform#1.0.0",
		firme.ClaimSWComponents: []any{
			map[int64]any{1: "BL2", 2: f.bl2},
			map[int64]any{1: SWTypeEK, 2: SlotMeasurement(ek)},
			map[int64]any{1: SWTypeAK, 2: akComponent},
		},
	}
	payload, err := cbor.Marshal(claims)
	require.NoError(t, err)
	signer, err := cose.NewSigner(cose.AlgorithmES384, f.iak)
	require.NoError(t, err)
	msg := cose.NewSign1Message()
	msg.Headers.Protected.SetAlgorithm(cose.AlgorithmES384)
	msg.Payload = payload
	require.NoError(t, msg.Sign(rand.Reader, nil, signer))
	token, err := msg.MarshalCBOR()
	require.NoError(t, err)

	records := map[string][]byte{
		LabelToken:    token,
		LabelQuote:    f.quote,
		LabelQuoteSig: f.quoteSig,
		LabelAKPub:    f.akPub,
		LabelEKPub:    f.ekPub,
	}
	if !noLog {
		records[LabelEventLog] = log
	}
	return makeCollection(t, records)
}

func (f *fixture) iakPEM(t *testing.T) string {
	der, err := x509.MarshalPKIXPublicKey(&f.iak.PublicKey)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// digestJSON returns a CoMID digest as the maker writes it: the IANA Named
// Information hash ID of the digest's size, the value in base64url.
func digestJSON(b []byte) []any {
	alg := map[int]int{32: 1, 48: 7, 64: 8}[len(b)]
	return []any{alg, base64.RawURLEncoding.EncodeToString(b)}
}

func measurementJSON(key string, value map[string]any) map[string]any {
	return map[string]any{"key": map[string]any{"type": "string", "value": key}, "value": value}
}

// loadComid returns the CoMID of a template as OSFV's firme_rdv3_corim.py
// writes it.
func loadComid(t *testing.T, triples map[string]any) *comid.Comid {
	data, err := json.Marshal(map[string]any{
		"tag-identity": map[string]any{"id": "test"},
		"entities":     []any{map[string]any{"name": "OSFV", "roles": []any{"tagCreator"}}},
		"triples":      triples,
	})
	require.NoError(t, err)
	var c comid.Comid
	require.NoError(t, c.FromJSON(data))
	require.NoError(t, c.Valid())
	return &c
}

func (f *fixture) trustAnchors(t *testing.T) []*comid.KeyTriple {
	c := loadComid(t, map[string]any{
		"attester-verification-keys": []any{map[string]any{
			"environment": map[string]any{
				"class":    map[string]any{"id": map[string]any{"type": "bytes", "value": b64(f.implID)}},
				"instance": map[string]any{"type": "ueid", "value": b64(f.instanceID)},
			},
			"verification-keys": []any{map[string]any{"type": "pkix-base64-key", "value": f.iakPEM(t)}},
		}},
	})
	var out []*comid.KeyTriple
	for kt := range c.Triples.IterAttestVerifKeys() {
		out = append(out, kt)
	}
	require.NoError(t, triplesValidator.ValidTriples(&c.Triples))
	return out
}

// references returns reference values; a launch event in changed gets
// another digest.
func (f *fixture) references(t *testing.T, changed string) []*comid.ValueTriple {
	ms := []any{
		measurementJSON(MkeyPlatformConfig, map[string]any{"raw-value": map[string]any{"type": "bytes", "value": b64(f.config)}}),
		measurementJSON(MkeySWComponent, map[string]any{"name": "BL2", "digests": []any{digestJSON(f.bl2)}}),
		measurementJSON(MkeyPCRDigest, map[string]any{"digests": []any{digestJSON(mustQuote(t, f.quote).PCRDigest)}}),
	}
	for _, e := range launchEvents {
		name := armEventNames[e.typ]
		if !configEvents[e.typ] {
			continue
		}
		d := eventDigest(e)
		if name == changed {
			d = bytes.Repeat([]byte{0xee}, 48)
		}
		ms = append(ms, measurementJSON(MkeyLaunchEvent, map[string]any{"name": name, "digests": []any{digestJSON(d)}}))
	}
	c := loadComid(t, map[string]any{
		"reference-values": []any{map[string]any{
			"environment":  map[string]any{"class": map[string]any{"id": map[string]any{"type": "bytes", "value": b64(f.implID)}}},
			"measurements": ms,
		}},
	})
	require.NoError(t, triplesValidator.ValidTriples(&c.Triples))
	var out []*comid.ValueTriple
	for vt := range c.Triples.IterRefVals() {
		out = append(out, vt)
	}
	return out
}

func mustQuote(t *testing.T, data []byte) *Quote {
	q, err := ParseQuote(data)
	require.NoError(t, err)
	return q
}

func (f *fixture) appraise(t *testing.T, data []byte, refs []*comid.ValueTriple) *ear.AttestationResult {
	impl := NewImplementation()
	evidence := &vts_appraisal.Evidence{MediaType: EvidenceMediaType, Data: data, Nonce: f.nonce}
	tas := f.trustAnchors(t)
	require.NoError(t, impl.ValidateEvidenceIntegrity(evidence, tas, refs))
	claims, err := impl.ExtractClaims(evidence, tas)
	require.NoError(t, err)
	// claims cross the plugin boundary as CBOR
	raw, err := cbor.Marshal(claims)
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, cbor.Unmarshal(raw, &decoded))
	result, err := impl.AppraiseClaims(decoded, refs)
	require.NoError(t, err)
	return result
}

func TestTrustAnchorIDs(t *testing.T) {
	f := newFixture(t)
	envs, err := NewImplementation().GetTrustAnchorIDs(&vts_appraisal.Evidence{
		MediaType: EvidenceMediaType, Data: f.evidence(t, f.log, false)})
	require.NoError(t, err)
	require.Len(t, envs, 1)
	assert.Equal(t, f.implID, envs[0].Class.ClassID.Bytes())
	assert.Equal(t, f.instanceID, envs[0].Instance.Bytes())
}

func TestAffirming(t *testing.T) {
	f := newFixture(t)
	data := f.evidence(t, f.log, false)
	r := f.appraise(t, data, f.references(t, ""))

	p := r.Submods[SubmodPlatform].TrustVector
	assert.Equal(t, ear.GenuineHardwareClaim, p.Hardware)
	assert.Equal(t, ear.TrustworthyInstanceClaim, p.InstanceIdentity)
	assert.Equal(t, ear.ApprovedConfigClaim, p.Configuration)
	assert.Equal(t, ear.ApprovedRuntimeClaim, p.Executables, "FTPM_EK and FTPM_AK are no reference values")
	assert.Equal(t, ear.TrustTierAffirming, *r.Submods[SubmodPlatform].Status)

	l := r.Submods[SubmodLaunch].TrustVector
	assert.Equal(t, ear.TrustworthyInstanceClaim, l.InstanceIdentity)
	assert.Equal(t, ear.ApprovedRuntimeClaim, l.Executables)
	assert.Equal(t, ear.ApprovedConfigClaim, l.Configuration)
	assert.Equal(t, ear.TrustTierAffirming, *r.Submods[SubmodLaunch].Status)
}

func TestNoReferences(t *testing.T) {
	f := newFixture(t)
	r := f.appraise(t, f.evidence(t, f.log, false), nil)
	assert.Equal(t, ear.NoClaim, r.Submods[SubmodLaunch].TrustVector.Executables)
	assert.Equal(t, ear.NoClaim, r.Submods[SubmodPlatform].TrustVector.Executables)
}

func TestNoEventLog(t *testing.T) {
	f := newFixture(t)
	r := f.appraise(t, f.evidence(t, nil, true), f.references(t, ""))
	l := r.Submods[SubmodLaunch].TrustVector
	assert.Equal(t, ear.ApprovedRuntimeClaim, l.Executables)
	assert.Equal(t, ear.NoClaim, l.Configuration)
	assert.Equal(t, ear.TrustTierAffirming, *r.Submods[SubmodLaunch].Status)
}

func TestLogDoesNotReplay(t *testing.T) {
	f := newFixture(t)
	changed := append([]logEvent{}, launchEvents...)
	changed[4].data = "another DLME"
	r := f.appraise(t, f.evidence(t, buildLog(changed), false), f.references(t, ""))
	assert.Equal(t, ear.ContraindicatedRuntimeClaim, r.Submods[SubmodLaunch].TrustVector.Executables)
	assert.Equal(t, ear.TrustTierContraindicated, *r.Submods[SubmodLaunch].Status)
}

func TestLaunchEventMismatch(t *testing.T) {
	f := newFixture(t)
	r := f.appraise(t, f.evidence(t, f.log, false), f.references(t, "DEBUG_CONFIG"))
	l := r.Submods[SubmodLaunch].TrustVector
	assert.Equal(t, ear.ApprovedRuntimeClaim, l.Executables)
	assert.Equal(t, ear.UnsupportableConfigClaim, l.Configuration)
	assert.Equal(t, ear.TrustTierContraindicated, *r.Submods[SubmodLaunch].Status)
}

func TestIntegrityFailures(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(f *fixture)
		data  func(t *testing.T, f *fixture, data []byte) []byte
		err   string
	}{
		{name: "stale nonce", data: func(t *testing.T, f *fixture, data []byte) []byte {
			f.nonce = bytes.Repeat([]byte{0x01}, 48)
			return data
		}, err: "freshness"},
		{name: "tampered token", data: func(t *testing.T, f *fixture, data []byte) []byte {
			out := append([]byte{}, data...)
			// the token's signature is the end of its record
			i := bytes.Index(out, f.quote)
			require.Positive(t, i)
			ev, err := ParseEvidence(data)
			require.NoError(t, err)
			sig := ev.Sign1.Signature
			j := bytes.Index(out, sig)
			require.Positive(t, j)
			out[j+len(sig)-1] ^= 1
			return out
		}, err: "signature"},
		{name: "AK not the firmware's", setup: func(f *fixture) {
			f.akComponent = bytes.Repeat([]byte{0x33}, 32)
		}, err: "FTPM_AK does not measure the AK"},
		{name: "AK not restricted", setup: func(f *fixture) {
			f.akPub = tpmPublic(&f.ak.PublicKey, tpmaFixedTPM|tpmaFixedParent|tpmaSign, tpmAlgECDSA)
		}, err: "restricted signing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			if tc.setup != nil {
				tc.setup(f)
			}
			data := f.evidence(t, f.log, false)
			if tc.data != nil {
				data = tc.data(t, f, data)
			}
			err := NewImplementation().ValidateEvidenceIntegrity(
				&vts_appraisal.Evidence{MediaType: EvidenceMediaType, Data: data, Nonce: f.nonce},
				f.trustAnchors(t), nil)
			assert.ErrorContains(t, err, tc.err)
		})
	}
}
