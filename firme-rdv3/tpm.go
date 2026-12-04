// SPDX-FileCopyrightText: 2026 3mdeb <contact@3mdeb.com>
//
// SPDX-License-Identifier: Apache-2.0

package firme_rdv3

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

// TPM 2.0 constants (TPM 2.0 Library, Part 2).
const (
	tpmGeneratedValue = 0xff544347
	tpmSTAttestQuote  = 0x8018

	tpmAlgECC    = 0x0023
	tpmAlgECDSA  = 0x0018
	tpmAlgNull   = 0x0010
	tpmAlgSHA256 = 0x000b
	tpmAlgSHA384 = 0x000c
	tpmAlgSHA512 = 0x000d

	tpmECCNistP256 = 0x0003
	tpmECCNistP384 = 0x0004

	tpmaFixedTPM    = 0x00000002
	tpmaFixedParent = 0x00000010
	tpmaRestricted  = 0x00010000
	tpmaDecrypt     = 0x00020000
	tpmaSign        = 0x00040000
)

type reader struct {
	b   []byte
	err error
}

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.b) {
		r.err = errors.New("ends early")
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u8() uint8 {
	if b := r.take(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *reader) u16() uint16 {
	if b := r.take(2); b != nil {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}

func (r *reader) u32() uint32 {
	if b := r.take(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

func (r *reader) u64() uint64 {
	if b := r.take(8); b != nil {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

func (r *reader) tpm2b() []byte {
	return r.take(int(r.u16()))
}

// PCRSelection is a TPMS_PCR_SELECTION: a bank and its selected PCRs, in
// index order.
type PCRSelection struct {
	Bank uint16
	PCRs []int
}

// Quote is a TPMS_ATTEST of a TPM2_Quote.
type Quote struct {
	ExtraData       []byte
	FirmwareVersion uint64
	Selections      []PCRSelection
	PCRDigest       []byte
}

// ParseQuote parses a TPMS_ATTEST and checks that the TPM made it
// (TPM_GENERATED_VALUE) as a quote.
func ParseQuote(data []byte) (*Quote, error) {
	r := &reader{b: data}
	magic, typ := r.u32(), r.u16()
	r.tpm2b() // qualifiedSigner
	q := &Quote{ExtraData: r.tpm2b()}
	r.take(17) // clockInfo
	q.FirmwareVersion = r.u64()
	count := r.u32()
	if r.err == nil && count > 16 {
		return nil, fmt.Errorf("quote selects %d PCR banks", count)
	}
	for i := uint32(0); i < count && r.err == nil; i++ {
		sel := PCRSelection{Bank: r.u16()}
		bitmap := r.take(int(r.u8()))
		for j, b := range bitmap {
			for bit := 0; bit < 8; bit++ {
				if b>>bit&1 == 1 {
					sel.PCRs = append(sel.PCRs, 8*j+bit)
				}
			}
		}
		q.Selections = append(q.Selections, sel)
	}
	q.PCRDigest = r.tpm2b()
	if r.err != nil {
		return nil, fmt.Errorf("quote is not a TPMS_ATTEST: %w", r.err)
	}
	if magic != tpmGeneratedValue {
		return nil, fmt.Errorf("quote magic is 0x%08x, not TPM_GENERATED_VALUE", magic)
	}
	if typ != tpmSTAttestQuote {
		return nil, fmt.Errorf("TPMS_ATTEST type is 0x%04x, not TPM_ST_ATTEST_QUOTE", typ)
	}
	return q, nil
}

// Signature is an ECDSA TPMT_SIGNATURE.
type Signature struct {
	HashAlg uint16
	R, S    *big.Int
}

// ParseSignature parses an ECDSA TPMT_SIGNATURE.
func ParseSignature(data []byte) (*Signature, error) {
	r := &reader{b: data}
	alg := r.u16()
	sig := &Signature{HashAlg: r.u16()}
	sig.R = new(big.Int).SetBytes(r.tpm2b())
	sig.S = new(big.Int).SetBytes(r.tpm2b())
	if r.err != nil {
		return nil, fmt.Errorf("quote signature is not a TPMT_SIGNATURE: %w", r.err)
	}
	if alg != tpmAlgECDSA {
		return nil, fmt.Errorf("quote signature algorithm is 0x%04x, not ECDSA", alg)
	}
	return sig, nil
}

// Public is an ECC TPMT_PUBLIC.
type Public struct {
	// Area is the TPMT_PUBLIC, the bytes the TPM hashes for the object's
	// name and the firmware measures (FTPM_EK, FTPM_AK).
	Area       []byte
	Attributes uint32
	Key        *ecdsa.PublicKey
}

// ParsePublic parses a TPM2B_PUBLIC of an ECC key, as tpm2-tools writes it
// (tpm2_createek -u, tpm2_readpublic -o).
func ParsePublic(data []byte, what string) (*Public, error) {
	outer := &reader{b: data}
	area := outer.tpm2b()
	if outer.err != nil || len(outer.b) != 0 {
		return nil, fmt.Errorf("%s is not a TPM2B_PUBLIC", what)
	}
	r := &reader{b: area}
	typ := r.u16()
	r.u16() // nameAlg
	pub := &Public{Area: area, Attributes: r.u32()}
	r.tpm2b() // authPolicy
	if r.u16() != tpmAlgNull {
		r.u16() // keyBits
		r.u16() // mode
	}
	if r.u16() != tpmAlgNull {
		r.u16() // scheme hash
	}
	curveID := r.u16()
	if r.u16() != tpmAlgNull {
		r.u16() // kdf hash
	}
	x, y := r.tpm2b(), r.tpm2b()
	if r.err != nil {
		return nil, fmt.Errorf("%s is not a TPMT_PUBLIC: %w", what, r.err)
	}
	if typ != tpmAlgECC {
		return nil, fmt.Errorf("%s is not an ECC key (type 0x%04x)", what, typ)
	}
	var curve elliptic.Curve
	switch curveID {
	case tpmECCNistP256:
		curve = elliptic.P256()
	case tpmECCNistP384:
		curve = elliptic.P384()
	default:
		return nil, fmt.Errorf("%s has TPM curve 0x%04x", what, curveID)
	}
	key := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	if !curve.IsOnCurve(key.X, key.Y) { //nolint:staticcheck // the key comes from evidence, check it
		return nil, fmt.Errorf("%s is not on its curve", what)
	}
	pub.Key = key
	return pub, nil
}

// IsRestrictedSigningKey reports whether the key signs only data the TPM
// made, and never leaves the TPM: fixedTPM, fixedParent, restricted, sign and
// not decrypt, the attributes of an attestation key.
func (p *Public) IsRestrictedSigningKey() bool {
	want := uint32(tpmaFixedTPM | tpmaFixedParent | tpmaRestricted | tpmaSign)
	return p.Attributes&(want|tpmaDecrypt) == want
}

// tpmHash returns the hash of a TPM algorithm ID.
func tpmHash(alg uint16) (crypto.Hash, error) {
	switch alg {
	case tpmAlgSHA256:
		return crypto.SHA256, nil
	case tpmAlgSHA384:
		return crypto.SHA384, nil
	case tpmAlgSHA512:
		return crypto.SHA512, nil
	}
	return 0, fmt.Errorf("TPM hash algorithm 0x%04x", alg)
}

// VerifyQuote checks the quote's signature with the attestation key.
func VerifyQuote(attest []byte, sig *Signature, ak *Public) error {
	h, err := tpmHash(sig.HashAlg)
	if err != nil {
		return fmt.Errorf("quote signature: %w", err)
	}
	hh := h.New()
	hh.Write(attest)
	if !ecdsa.Verify(ak.Key, hh.Sum(nil), sig.R, sig.S) {
		return errors.New("quote signature does not verify with the AK")
	}
	return nil
}

// SlotMeasurement returns the measurement value of a TPM key's software
// component in the platform token: the RSE extends an empty slot with the
// SHA-256 of its TPMT_PUBLIC, so the value is SHA-256(32 zero bytes ||
// SHA-256(TPMT_PUBLIC)).
func SlotMeasurement(pub *Public) []byte {
	inner := sha256.Sum256(pub.Area)
	outer := sha256.Sum256(append(make([]byte, 32), inner[:]...))
	return outer[:]
}

// PATChallenge returns the challenge the attester asks the platform token
// for: SHA-384(TPMS_ATTEST || TPMT_SIGNATURE), which binds the token to the
// quote.
func PATChallenge(attest, sig []byte) []byte {
	h := sha512.New384()
	h.Write(attest)
	h.Write(sig)
	return h.Sum(nil)
}
