// SPDX-FileCopyrightText: 2026 3mdeb <contact@3mdeb.com>
//
// SPDX-License-Identifier: Apache-2.0

package firme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"fmt"
	"math/big"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/ear"
	cose "github.com/veraison/go-cose"
)

// Claim keys of the Arm CCA platform token (draft-ffm-rats-cca-token, and
// TF-M's tfm_attest_iat_defs.h with ATTEST_TOKEN_PROFILE_ARM_CCA), which a
// FIRME platform token uses.
const (
	ClaimNonce          = 10
	ClaimInstanceID     = 256
	ClaimProfile        = 265
	ClaimLifecycle      = 2395
	ClaimImplID         = 2396
	ClaimSWComponents   = 2399
	ClaimVerifService   = 2400
	ClaimPlatformConfig = 2401
	ClaimPlatformHash   = 2402
)

// Keys of a software component of claim 2399.
const (
	swType    = 1
	swValue   = 2
	swVersion = 4
	swSigner  = 5
)

// SWComponent is an entry of claim 2399.
type SWComponent struct {
	Type    string `json:"measurement-type,omitempty"`
	Value   []byte `json:"measurement-value"`
	Version string `json:"version,omitempty"`
	Signer  []byte `json:"signer-id,omitempty"`
}

// DecodeSign1 decodes a tagged or untagged COSE_Sign1 and its payload, a map
// of claims by integer key. The signature is VerifySign1's.
func DecodeSign1(data []byte, what string) (*cose.Sign1Message, map[int64]any, error) {
	var msg cose.Sign1Message
	if err := msg.UnmarshalCBOR(data); err != nil {
		var untagged cose.UntaggedSign1Message
		if err2 := untagged.UnmarshalCBOR(data); err2 != nil {
			return nil, nil, fmt.Errorf("%s token is not a COSE_Sign1: %w", what, err)
		}
		msg = cose.Sign1Message(untagged)
	}
	claims := map[int64]any{}
	if err := cbor.Unmarshal(msg.Payload, &claims); err != nil {
		return nil, nil, fmt.Errorf("%s token payload is not a claims map: %w", what, err)
	}
	return &msg, claims, nil
}

// VerifySign1 checks a COSE_Sign1's signature with the key, by the algorithm
// of its protected header.
func VerifySign1(msg *cose.Sign1Message, key *ecdsa.PublicKey, what string) error {
	alg, err := msg.Headers.Protected.Algorithm()
	if err != nil {
		return fmt.Errorf("%s token: no algorithm in the protected header: %w", what, err)
	}
	verifier, err := cose.NewVerifier(alg, key)
	if err != nil {
		return fmt.Errorf("%s token: %w", what, err)
	}
	if err := msg.Verify(nil, verifier); err != nil {
		return fmt.Errorf("%s token signature does not verify: %w", what, err)
	}
	return nil
}

// ClaimBytes returns a byte string claim, or an error when it is missing.
func ClaimBytes(claims map[int64]any, key int64, what string) ([]byte, error) {
	v, ok := claims[key].([]byte)
	if !ok {
		return nil, fmt.Errorf("%s token: claim %d is missing or not a byte string", what, key)
	}
	return v, nil
}

// ClaimString returns a text claim, or "".
func ClaimString(claims map[int64]any, key int64) string {
	v, _ := claims[key].(string)
	return v
}

// ClaimInt returns an integer claim, and whether it is there.
func ClaimInt(claims map[int64]any, key int64) (int64, bool) {
	switch v := claims[key].(type) {
	case uint64:
		return int64(v), true
	case int64:
		return v, true
	}
	return 0, false
}

// MapGet returns the value of an integer key of a decoded CBOR map.
func MapGet(m any, key int64) any {
	switch mm := m.(type) {
	case map[any]any:
		for k, v := range mm {
			switch kk := k.(type) {
			case uint64:
				if int64(kk) == key {
					return v
				}
			case int64:
				if kk == key {
					return v
				}
			}
		}
	case map[int64]any:
		return mm[key]
	}
	return nil
}

// DecodeSWComponents decodes claim 2399.
func DecodeSWComponents(v any) ([]SWComponent, error) {
	list, ok := v.([]any)
	if !ok {
		return nil, errors.New("platform token: claim 2399 is not an array")
	}
	out := make([]SWComponent, 0, len(list))
	for i, item := range list {
		value, ok := MapGet(item, swValue).([]byte)
		if !ok {
			return nil, fmt.Errorf("platform token: software component %d has no measurement value", i)
		}
		comp := SWComponent{Value: value}
		comp.Type, _ = MapGet(item, swType).(string)
		comp.Version, _ = MapGet(item, swVersion).(string)
		comp.Signer, _ = MapGet(item, swSigner).([]byte)
		out = append(out, comp)
	}
	return out, nil
}

// ECDSAKey returns the public key of an uncompressed EC point (P-256 or
// P-384) or of an EC2 COSE_Key, checked to be on its curve.
func ECDSAKey(raw []byte) (*ecdsa.PublicKey, error) {
	if len(raw) > 0 && raw[0] == 0x04 {
		switch len(raw) {
		case 97:
			return pointKey(elliptic.P384(), raw[1:49], raw[49:])
		case 65:
			return pointKey(elliptic.P256(), raw[1:33], raw[33:])
		}
	}
	key := map[int64]any{}
	if err := cbor.Unmarshal(raw, &key); err != nil {
		return nil, fmt.Errorf("key is no EC point or COSE_Key: %w", err)
	}
	kty, _ := ClaimInt(key, 1)
	crv, _ := ClaimInt(key, -1)
	x, xok := key[-2].([]byte)
	y, yok := key[-3].([]byte)
	if kty != 2 || !xok || !yok {
		return nil, errors.New("key is not an EC2 COSE_Key")
	}
	switch crv {
	case 1:
		return pointKey(elliptic.P256(), x, y)
	case 2:
		return pointKey(elliptic.P384(), x, y)
	case 3:
		return pointKey(elliptic.P521(), x, y)
	}
	return nil, fmt.Errorf("key has COSE curve %d", crv)
}

func pointKey(curve elliptic.Curve, x, y []byte) (*ecdsa.PublicKey, error) {
	k := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	if !curve.IsOnCurve(k.X, k.Y) { //nolint:staticcheck // the key comes from evidence, check it
		return nil, errors.New("key is not on its curve")
	}
	return k, nil
}

// Security lifecycle states of claim 2395 (bits 15:12), as in the CCA
// platform token and RFC 9783, section 4.3.1.
const (
	LifecycleUnknown             = 0x0
	LifecycleAssemblyAndTest     = 0x1
	LifecycleRoTProvisioning     = 0x2
	LifecycleSecured             = 0x3
	LifecycleNonCCAPlatformDebug = 0x4
	LifecycleRecoverableDebug    = 0x5
	LifecycleDecommissioned      = 0x6
)

// LifecycleState returns the state of a claim 2395 value.
func LifecycleState(v uint64) uint64 {
	return (v >> 12) & 0xf
}

// LifecycleName returns the name of a claim 2395 value's state.
func LifecycleName(v uint64) string {
	names := map[uint64]string{
		LifecycleUnknown: "unknown", LifecycleAssemblyAndTest: "assembly_and_test",
		LifecycleRoTProvisioning: "cca_platform_rot_provisioning", LifecycleSecured: "secured",
		LifecycleNonCCAPlatformDebug: "non_cca_platform_debug",
		LifecycleRecoverableDebug:    "recoverable_cca_platform_rot_debug",
		LifecycleDecommissioned:      "decommissioned",
	}
	if name, ok := names[LifecycleState(v)]; ok {
		return name
	}
	return "invalid"
}

// LifecycleInstanceClaim returns the instance identity claim of a lifecycle:
// trustworthy only when secured, or debugged outside the platform RoT.
func LifecycleInstanceClaim(v uint64) ear.TrustClaim {
	switch LifecycleState(v) {
	case LifecycleSecured, LifecycleNonCCAPlatformDebug:
		return ear.TrustworthyInstanceClaim
	}
	return ear.UntrustworthyInstanceClaim
}
