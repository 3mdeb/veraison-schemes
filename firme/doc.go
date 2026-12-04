// SPDX-FileCopyrightText: 2026 3mdeb <contact@3mdeb.com>
//
// SPDX-License-Identifier: Apache-2.0

// Package firme holds what Veraison attestation schemes for Arm FIRME
// attestation (DEN0149) with an Arm DRTM launch (DEN0113) share, whatever the
// token's vendor: the DRTM event log and its replay to measurement registers,
// the CMW collection that carries a token with its event log, the claims and
// COSE handling of a CCA platform token, its lifecycle, and the appraisal of
// its software components and of the kernel's events against CoRIM reference
// values. It is a library, not a scheme: a scheme adds the token's layout,
// its trust anchor and its submods. See README.md.
package firme
