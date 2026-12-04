// SPDX-FileCopyrightText: 2026 3mdeb <contact@3mdeb.com>
//
// SPDX-License-Identifier: Apache-2.0

package firme

import (
	"bytes"

	"github.com/veraison/corim/comid"
	"github.com/veraison/ear"
	"go.uber.org/zap"
)

// ReadKey returns a measurement's key when it is a string, or "".
func ReadKey(m *comid.Measurement) string {
	if m.Key == nil || !m.Key.IsSet() || m.Key.Type() != comid.StringType {
		return ""
	}
	return m.Key.Value.String()
}

// FirstDigest returns a measurement's first digest, or nil.
func FirstDigest(m *comid.Measurement) []byte {
	if m.Val.Digests == nil || len(*m.Val.Digests) == 0 {
		return nil
	}
	return (*m.Val.Digests)[0].Value
}

// PlatformReference holds the reference values of a CCA platform token: its
// platform config, and its software components by measurement value, each
// with its measurement type ("" for any).
type PlatformReference struct {
	Config     []byte
	HasConfig  bool
	Components map[string]string
}

// AddComponent adds a software component measurement: its first digest, of
// the measurement's name as its type.
func (r *PlatformReference) AddComponent(m *comid.Measurement) {
	if r.Components == nil {
		r.Components = map[string]string{}
	}
	if digest := FirstDigest(m); digest != nil {
		name := ""
		if m.Val.Name != nil {
			name = *m.Val.Name
		}
		r.Components[string(digest)] = name
	}
}

// SetConfig sets the platform config from a measurement's raw value.
func (r *PlatformReference) SetConfig(m *comid.Measurement) {
	if m.Val.RawValue != nil {
		r.Config = m.Val.RawValue.Bytes()
		r.HasConfig = true
	}
}

// AppraisePlatform appraises a CCA platform token whose signature verified:
// the hardware is genuine, the instance trustworthy unless the lifecycle is
// a platform RoT debug or another untrusted one, the configuration approved
// when the platform config matches its reference value, and the executables
// an approved runtime when every software component matches one. Without
// reference values only the hardware and the instance are appraised.
func AppraisePlatform(
	logger *zap.SugaredLogger,
	tv *ear.TrustVector,
	lifecycle uint64,
	config []byte,
	components []SWComponent,
	ref *PlatformReference,
) {
	tv.Hardware = ear.GenuineHardwareClaim
	tv.InstanceIdentity = LifecycleInstanceClaim(lifecycle)
	if ref == nil {
		logger.Debug("no platform reference values")
		return
	}
	if ref.HasConfig {
		if bytes.Equal(ref.Config, config) {
			tv.Configuration = ear.ApprovedConfigClaim
		} else {
			tv.Configuration = ear.UnsafeConfigClaim
		}
	}
	tv.Executables = ear.ApprovedRuntimeClaim
	for i, comp := range components {
		name, ok := ref.Components[string(comp.Value)]
		if !ok || (name != "" && name != comp.Type) {
			logger.Debugw("software component matches no reference value", "index", i, "type", comp.Type)
			tv.Executables = ear.UnrecognizedRuntimeClaim
			return
		}
	}
}

// AddEventReference adds a kernel event measurement: its name, the event's
// description, with every digest it allows.
func AddEventReference(refs map[string][][]byte, m *comid.Measurement) {
	if m.Val.Name == nil || m.Val.Digests == nil {
		return
	}
	for _, d := range *m.Val.Digests {
		refs[*m.Val.Name] = append(refs[*m.Val.Name], d.Value)
	}
}
