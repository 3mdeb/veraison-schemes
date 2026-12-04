// SPDX-FileCopyrightText: 2026 3mdeb <contact@3mdeb.com>
//
// SPDX-License-Identifier: Apache-2.0

package firme

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/cmw"
	"github.com/veraison/corim/comid"
	"github.com/veraison/ear"
	cose "github.com/veraison/go-cose"
	"go.uber.org/zap"
)

type testEvent struct {
	typ  uint32
	data string
}

// buildLog returns a crypto-agile event log with SHA-384 digests: the Spec
// ID event, then the events, each with the SHA-384 of its data.
func buildLog(events []testEvent) []byte {
	le := binary.LittleEndian
	var spec bytes.Buffer
	spec.WriteString("Spec ID Event03\x00")
	spec.Write(make([]byte, 8)) // platform class, versions, uintn size
	_ = binary.Write(&spec, le, uint32(1))
	_ = binary.Write(&spec, le, uint16(TPMAlgSHA384))
	_ = binary.Write(&spec, le, uint16(48))
	spec.WriteByte(0) // vendor info size

	var out bytes.Buffer
	_ = binary.Write(&out, le, uint32(0))
	_ = binary.Write(&out, le, uint32(EvNoAction))
	out.Write(make([]byte, 20))
	_ = binary.Write(&out, le, uint32(spec.Len()))
	out.Write(spec.Bytes())
	for _, ev := range events {
		d := sha512.Sum384([]byte(ev.data))
		_ = binary.Write(&out, le, uint32(17))
		_ = binary.Write(&out, le, ev.typ)
		_ = binary.Write(&out, le, uint32(1))
		_ = binary.Write(&out, le, uint16(TPMAlgSHA384))
		out.Write(d[:])
		_ = binary.Write(&out, le, uint32(len(ev.data)))
		out.WriteString(ev.data)
	}
	return out.Bytes()
}

var launch = []testEvent{
	{EvtypeArmBase + 1, "DCE"},
	{EvtypeArmDLME, "DLME"},
	{EvtypeArmNoAction, "note"},
	{EvtypeArmSeparator, "separator"},
	{0xd, "CMDLINE"},
	{0xd, "initrd"},
}

func digest(s string) []byte {
	d := sha512.Sum384([]byte(s))
	return d[:]
}

func TestParseEventLog(t *testing.T) {
	log, err := ParseEventLog(buildLog(launch))
	require.NoError(t, err)
	assert.Len(t, log.Events, 6)
	assert.Len(t, log.DCEEvents(), 3, "the no-action event is not extended")
	assert.Len(t, log.AllEvents(), 5)
	kernel := log.KernelLogEvents(TPMAlgSHA384)
	require.Len(t, kernel, 2)
	assert.Equal(t, "CMDLINE", kernel[0].Description)
	assert.Equal(t, digest("initrd"), kernel[1].Digest)
	dlme, err := log.DLME()
	require.NoError(t, err)
	assert.Equal(t, "DLME", dlme.Description())
}

func TestParseEventLogRejects(t *testing.T) {
	full := buildLog(launch)
	_, err := ParseEventLog(full[:len(full)-3])
	assert.ErrorContains(t, err, "ends inside")
	_, err = ParseEventLog(buildLog(launch[:3]))
	assert.ErrorContains(t, err, "EVTYPE_ARM_SEPARATOR")
	_, err = ParseEventLog(make([]byte, 16))
	assert.ErrorContains(t, err, "too short")
}

func TestFold(t *testing.T) {
	_, newHash, err := TPMAlgFor(48)
	require.NoError(t, err)
	h := sha512.New384()
	h.Write(make([]byte, 48))
	h.Write(digest("a"))
	assert.Equal(t, h.Sum(nil), Fold(newHash, 48, [][]byte{digest("a")}))
	_, _, err = TPMAlgFor(20)
	assert.Error(t, err)
}

func TestMatchEvents(t *testing.T) {
	events := []LogEvent{{"CMDLINE", digest("CMDLINE")}, {"initrd", digest("initrd")}, {"ACPI:DSDT", digest("x")}}
	refs := map[string][][]byte{"CMDLINE": {digest("other"), digest("CMDLINE")}, "initrd": {digest("initrd")}}
	assert.Empty(t, MatchEvents(refs, events), "events without references are not checked")
	refs["initrd"] = [][]byte{digest("other")}
	assert.Equal(t, []string{"kernel event 2 (initrd) matches no reference value"}, MatchEvents(refs, events))
	assert.Equal(t, []string{"the log has no kernel event"},
		MatchEvents(map[string][][]byte{"kernel": {digest("k")}}, events))
}

const collectionType = "tag:example.com,2026:evidence#1"

func collection(t *testing.T, ctype string, items map[string][2]string) []byte {
	t.Helper()
	c, err := cmw.NewCollection(ctype)
	require.NoError(t, err)
	for label, item := range items {
		m, err := cmw.NewMonad(item[0], []byte(item[1]))
		require.NoError(t, err)
		require.NoError(t, c.AddCollectionItem(label, m))
	}
	data, err := c.MarshalCBOR()
	require.NoError(t, err)
	return data
}

func TestUnpackCollection(t *testing.T) {
	want := []CollectionItem{{Label: "token", MediaType: "application/token"}, {Label: "log", MediaType: "application/log"}}
	data := collection(t, collectionType, map[string][2]string{
		"token": {"application/token", "T"}, "log": {"application/log", "L"},
	})
	got, err := UnpackCollection(data, collectionType, want)
	require.NoError(t, err)
	assert.Equal(t, []byte("T"), got["token"])
	assert.Equal(t, []byte("L"), got["log"])
	assert.Equal(t, `application/cmw+cbor; cmwc_t="`+collectionType+`"`, CollectionMediaType(collectionType))

	_, err = UnpackCollection(data, "tag:example.com,2026:other", want)
	assert.ErrorContains(t, err, "collection type")
	data = collection(t, collectionType, map[string][2]string{"token": {"application/other", "T"}})
	_, err = UnpackCollection(data, collectionType, want)
	assert.ErrorContains(t, err, "has type")
	data = collection(t, collectionType, map[string][2]string{"token": {"application/token", "T"}})
	_, err = UnpackCollection(data, collectionType, want)
	assert.ErrorContains(t, err, "has no log")
}

func TestLifecycle(t *testing.T) {
	assert.Equal(t, "secured", LifecycleName(0x3000))
	assert.Equal(t, "recoverable_cca_platform_rot_debug", LifecycleName(0x5004))
	assert.Equal(t, "invalid", LifecycleName(0x9000))
	assert.Equal(t, ear.TrustworthyInstanceClaim, LifecycleInstanceClaim(0x3001))
	assert.Equal(t, ear.TrustworthyInstanceClaim, LifecycleInstanceClaim(0x4000))
	assert.Equal(t, ear.UntrustworthyInstanceClaim, LifecycleInstanceClaim(0x5020))
}

// sign1 returns a COSE_Sign1 with ES384 over the claims, and its key.
func sign1(t *testing.T, claims map[int64]any) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	signer, err := cose.NewSigner(cose.AlgorithmES384, key)
	require.NoError(t, err)
	payload, err := cbor.Marshal(claims)
	require.NoError(t, err)
	msg := cose.NewSign1Message()
	msg.Headers.Protected.SetAlgorithm(cose.AlgorithmES384)
	msg.Payload = payload
	require.NoError(t, msg.Sign(rand.Reader, nil, signer))
	data, err := msg.MarshalCBOR()
	require.NoError(t, err)
	return data, key
}

func TestPlatformToken(t *testing.T) {
	data, key := sign1(t, map[int64]any{
		ClaimNonce:     []byte{1, 2},
		ClaimProfile:   "tag:arm.com,2023:cca_platform#1.0.0",
		ClaimLifecycle: 0x3000,
		ClaimSWComponents: []any{
			map[int64]any{swType: "BL2", swValue: digest("bl2"), swVersion: "1.0"},
			map[int64]any{swValue: digest("bl31")},
		},
	})
	msg, claims, err := DecodeSign1(data, "platform")
	require.NoError(t, err)
	require.NoError(t, VerifySign1(msg, &key.PublicKey, "platform"))
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	assert.ErrorContains(t, VerifySign1(msg, &other.PublicKey, "platform"), "does not verify")

	nonce, err := ClaimBytes(claims, ClaimNonce, "platform")
	require.NoError(t, err)
	assert.Equal(t, []byte{1, 2}, nonce)
	_, err = ClaimBytes(claims, ClaimInstanceID, "platform")
	assert.ErrorContains(t, err, "claim 256")
	life, ok := ClaimInt(claims, ClaimLifecycle)
	assert.True(t, ok)
	assert.EqualValues(t, 0x3000, life)
	comps, err := DecodeSWComponents(claims[ClaimSWComponents])
	require.NoError(t, err)
	assert.Equal(t, []SWComponent{{Type: "BL2", Value: digest("bl2"), Version: "1.0"}, {Value: digest("bl31")}}, comps)
}

func TestECDSAKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	point := elliptic.Marshal(elliptic.P384(), key.X, key.Y) //nolint:staticcheck // the encoding under test
	got, err := ECDSAKey(point)
	require.NoError(t, err)
	assert.True(t, got.Equal(&key.PublicKey))
	coseKey, err := cbor.Marshal(map[int64]any{1: 2, -1: 2, -2: key.X.FillBytes(make([]byte, 48)), -3: key.Y.FillBytes(make([]byte, 48))})
	require.NoError(t, err)
	got, err = ECDSAKey(coseKey)
	require.NoError(t, err)
	assert.True(t, got.Equal(&key.PublicKey))
	point[len(point)-1] ^= 1
	_, err = ECDSAKey(point)
	assert.Error(t, err)
}

func measurement(t *testing.T, key string) *comid.Measurement {
	t.Helper()
	m, err := comid.NewMeasurement(key, comid.StringType)
	require.NoError(t, err)
	return m
}

func TestAppraisePlatform(t *testing.T) {
	logger := zap.NewNop().Sugar()
	comps := []SWComponent{{Type: "BL2", Value: digest("bl2")}, {Value: digest("bl31")}}
	ref := &PlatformReference{}
	for _, c := range comps {
		m := measurement(t, "component").AddDigest(7, c.Value)
		if c.Type != "" {
			name := c.Type
			m.Val.Name = &name
		}
		assert.Equal(t, "component", ReadKey(m))
		ref.AddComponent(m)
	}
	cfg := measurement(t, "config").SetRawValueBytes([]byte("cfg"), nil)
	ref.SetConfig(cfg)

	tv := &ear.TrustVector{}
	AppraisePlatform(logger, tv, 0x3000, []byte("cfg"), comps, ref)
	assert.Equal(t, ear.GenuineHardwareClaim, tv.Hardware)
	assert.Equal(t, ear.TrustworthyInstanceClaim, tv.InstanceIdentity)
	assert.Equal(t, ear.ApprovedConfigClaim, tv.Configuration)
	assert.Equal(t, ear.ApprovedRuntimeClaim, tv.Executables)

	tv = &ear.TrustVector{}
	AppraisePlatform(logger, tv, 0x5000, []byte("other"), append(comps, SWComponent{Value: digest("x")}), ref)
	assert.Equal(t, ear.UntrustworthyInstanceClaim, tv.InstanceIdentity)
	assert.Equal(t, ear.UnsafeConfigClaim, tv.Configuration)
	assert.Equal(t, ear.UnrecognizedRuntimeClaim, tv.Executables)

	tv = &ear.TrustVector{}
	renamed := []SWComponent{{Type: "BL1", Value: digest("bl2")}}
	AppraisePlatform(logger, tv, 0x3000, nil, renamed, ref)
	assert.Equal(t, ear.UnrecognizedRuntimeClaim, tv.Executables, "a component of another type")

	tv = &ear.TrustVector{}
	AppraisePlatform(logger, tv, 0x3000, nil, comps, nil)
	assert.Equal(t, ear.NoClaim, tv.Executables)
}

func TestAddEventReference(t *testing.T) {
	refs := map[string][][]byte{}
	m := measurement(t, "event").AddDigest(7, digest("a")).AddDigest(7, digest("b"))
	name := "CMDLINE"
	m.Val.Name = &name
	AddEventReference(refs, m)
	AddEventReference(refs, measurement(t, "event"))
	assert.Equal(t, map[string][][]byte{"CMDLINE": {digest("a"), digest("b")}}, refs)
	assert.Equal(t, digest("a"), FirstDigest(m))
}
