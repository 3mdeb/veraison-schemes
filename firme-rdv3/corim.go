// SPDX-FileCopyrightText: 2026 3mdeb <contact@3mdeb.com>
//
// SPDX-License-Identifier: Apache-2.0

package firme_rdv3

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/corim/extensions"
	"github.com/veraison/services/scheme/common"
	"github.com/veraison/services/scheme/firme"
)

// ProfileString is the CoRIM profile of the scheme's trust anchors and
// reference values (OSFV's lib/firme_rdv3_corim.py makes them).
const ProfileString = "tag:3mdeb.com,2026:firme-rdv3/corim#1.0.0"

// Measurement keys of the reference values.
const (
	// MkeyPlatformConfig: the token's platform config (2401), raw value.
	MkeyPlatformConfig = "platform-config"
	// MkeySWComponent: a software component of the token (2399) but the
	// fTPM's keys: its measurement value as the digest, its type as the
	// name ("" or no name: any type).
	MkeySWComponent = "sw-component"
	// MkeyPCRDigest: the quote's PCR digest, the launch's measurements.
	MkeyPCRDigest = "pcr-digest"
	// MkeyLaunchEvent: a configuration event of the launch, by name (see
	// EventName), with every digest it may have.
	MkeyLaunchEvent = "launch-event"
)

var measurementKeys = map[string]bool{
	MkeyPlatformConfig: true,
	MkeySWComponent:    true,
	MkeyPCRDigest:      true,
	MkeyLaunchEvent:    true,
}

// TrustAnchors are the keys of a platform's trust anchor triple.
type TrustAnchors struct {
	// IAK is the key the RSE signs the platform token with (the CPAK on
	// RD-V3), a P-384 key.
	IAK *ecdsa.PublicKey
	// EKCA is the CA of the EK certificate, or nil.
	EKCA *x509.Certificate
}

// ReadTrustAnchors returns the trust anchors of the triples: one key
// (pkix-base64-key), the IAK, and at most one certificate (pkix-base64-cert),
// the EK CA.
func ReadTrustAnchors(triples []*comid.KeyTriple) (*TrustAnchors, error) {
	if len(triples) != 1 {
		return nil, fmt.Errorf("expected 1 trust anchor triple, found %d", len(triples))
	}
	return readKeys(triples[0].VerifKeys)
}

func readKeys(keys []*comid.CryptoKey) (*TrustAnchors, error) {
	ta := &TrustAnchors{}
	for _, key := range keys {
		switch key.Type() {
		case comid.PKIXBase64KeyType:
			if ta.IAK != nil {
				return nil, errors.New("more than one IAK")
			}
			pub, err := key.PublicKey()
			if err != nil {
				return nil, fmt.Errorf("IAK: %w", err)
			}
			iak, ok := pub.(*ecdsa.PublicKey)
			if !ok || iak.Curve != elliptic.P384() {
				return nil, errors.New("the IAK is not a P-384 key")
			}
			ta.IAK = iak
		case comid.PKIXBase64CertType:
			if ta.EKCA != nil {
				return nil, errors.New("more than one EK CA")
			}
			block, _ := pem.Decode([]byte(key.String()))
			if block == nil {
				return nil, errors.New("the EK CA is not a PEM certificate")
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("EK CA: %w", err)
			}
			ta.EKCA = cert
		default:
			return nil, fmt.Errorf("trust anchor key of type %s", key.Type())
		}
	}
	if ta.IAK == nil {
		return nil, errors.New("no IAK (pkix-base64-key) in the trust anchor")
	}
	return ta, nil
}

// References are the reference values of a platform.
type References struct {
	Platform    *firme.PlatformReference
	PCRDigests  [][]byte
	LaunchEvent map[string][][]byte
}

// ReadReferences collects the reference values of the triples.
func ReadReferences(triples []*comid.ValueTriple) (*References, error) {
	refs := &References{LaunchEvent: map[string][][]byte{}}
	for _, triple := range triples {
		for i := range triple.Measurements.Values {
			m := &triple.Measurements.Values[i]
			switch firme.ReadKey(m) {
			case MkeyPlatformConfig:
				if refs.Platform == nil {
					refs.Platform = &firme.PlatformReference{}
				}
				refs.Platform.SetConfig(m)
			case MkeySWComponent:
				if refs.Platform == nil {
					refs.Platform = &firme.PlatformReference{}
				}
				refs.Platform.AddComponent(m)
			case MkeyPCRDigest:
				if d := firme.FirstDigest(m); d != nil {
					refs.PCRDigests = append(refs.PCRDigests, d)
				}
			case MkeyLaunchEvent:
				firme.AddEventReference(refs.LaunchEvent, m)
			default:
				return nil, fmt.Errorf("reference value of unknown key %q", firme.ReadKey(m))
			}
		}
	}
	return refs, nil
}

func validateMeasurements(measurements []comid.Measurement) error {
	for i := range measurements {
		m := &measurements[i]
		key := firme.ReadKey(m)
		if !measurementKeys[key] {
			return fmt.Errorf("measurement %d: key %q is none of the scheme's", i, key)
		}
		switch key {
		case MkeyPlatformConfig:
			if m.Val.RawValue == nil {
				return fmt.Errorf("measurement %d: %s has no raw value", i, key)
			}
		case MkeyLaunchEvent:
			if m.Val.Name == nil || firme.FirstDigest(m) == nil {
				return fmt.Errorf("measurement %d: %s needs a name and digests", i, key)
			}
		default:
			if firme.FirstDigest(m) == nil {
				return fmt.Errorf("measurement %d: %s has no digest", i, key)
			}
		}
	}
	return nil
}

func validateEnvironment(env *comid.Environment) error {
	if env.Class == nil || env.Class.ClassID == nil {
		return errors.New("environment has no class ID (the token's implementation ID)")
	}
	return nil
}

// triplesValidator checks the triples of the scheme's CoRIMs.
var triplesValidator = &common.TriplesValidator{
	EnviromentValidator: validateEnvironment,
	TAEnviromentValidator: func(env *comid.Environment) error {
		if err := validateEnvironment(env); err != nil {
			return err
		}
		if env.Instance == nil {
			return errors.New("trust anchor environment has no instance (the token's instance ID)")
		}
		return nil
	},
	CryptoKeysValidator: func(keys []*comid.CryptoKey) error {
		_, err := readKeys(keys)
		return err
	},
	MeasurementsValidator: validateMeasurements,
}

func init() {
	profileID, err := corim.NewProfileFromString(ProfileString)
	if err != nil {
		panic(err)
	}

	extMap := extensions.NewMap().Add(comid.ExtTriples, triplesValidator)
	if err := corim.RegisterProfile(profileID, extMap); err != nil {
		panic(err)
	}
}
