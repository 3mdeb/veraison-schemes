<!--
SPDX-FileCopyrightText: 2026 3mdeb <contact@3mdeb.com>

SPDX-License-Identifier: Apache-2.0
-->

# firme-rdv3: Veraison scheme of FIRME attestation on the Arm RD-V3 FVP

Appraises the evidence of a DRTM launch on the RD-V3 FVP of drtm-poc: an EL3
firmware TPM (fTPM) in TF-A BL31 quotes the DRTM PCRs, and the RSE's FIRME
platform token vouches for the quote and for the fTPM's keys. It builds on the
`firme` library (`../firme`).

## Evidence

`application/cmw+cbor; cmwc_t="tag:3mdeb.com,2026:firme-rdv3#1.0.0"`, a CBOR CMW
collection of the records drtm-poc's `guest/firme-tpm-evidence.sh evidence`
writes for one nonce:

| Label       | Media type                                                                   | Content                                    |
| ----------- | ---------------------------------------------------------------------------- | ------------------------------------------ |
| `token`     | `application/eat+cwt; eat_profile="tag:arm.com,2023:cca_platform#1.0.0"`    | the platform token (`pat.cbor`)            |
| `quote`     | `application/vnd.tcg.tpms-attest`                                            | the quote's TPMS_ATTEST (`quote.msg`)      |
| `quote-sig` | `application/vnd.tcg.tpmt-signature`                                         | its TPMT_SIGNATURE (`quote.sig`)           |
| `ak-pub`    | `application/vnd.tcg.tpm2b-public`                                           | the AK, TPM2B_PUBLIC (`ak.pub`)            |
| `ek-pub`    | `application/vnd.tcg.tpm2b-public`                                           | the EK, TPM2B_PUBLIC (`ek.pub`)            |
| `ek-cert`   | `application/pkix-cert`                                                      | optional: the EK certificate (`ek.crt`)    |
| `event-log` | `application/vnd.arm.drtm-event-log`                                         | optional: the DRTM event log               |

## Why no credential activation

The fTPM state is volatile: every cold boot manufactures the TPM. Its
endorsement seed comes from the RSE hardware unique key, so the EK is the same
on every boot, but the scheme does not depend on that and keeps neither the EK
nor an AK as a trust anchor or a reference value. Binding an AK to the EK by
credential activation needs a round trip with the verifier that the
background-check model of Veraison has no room for. Instead BL31 (TF-A 0036-0038) creates the AK, a
restricted ECDSA P-384 signing key, at boot, makes it persistent at
`0x81010100`, and measures the SHA-256 of the EK's and the AK's TPMT_PUBLIC into
RSE slots 15 and 16. The platform token, signed with the IAK, reports them as
the `FTPM_EK` and `FTPM_AK` software components, so the token alone vouches for
this boot's keys. The only trust anchor is the IAK, which stays the same across
boots.

## Appraisal

Integrity (else every claim is 99, crypto validation failed):

- the token's signature verifies with the IAK of the trust anchor, found by the
  token's implementation ID (class) and instance ID (instance);
- the token's challenge is SHA-384(quote || signature);
- `FTPM_AK` measures `ak-pub`, a fixedTPM restricted signing key, and
  `FTPM_EK` measures `ek-pub`: SHA-256(32 zero bytes || SHA-256(TPMT_PUBLIC));
- the quote is the TPM's (TPM_GENERATED_VALUE), its signature verifies with the
  AK and its qualifying data is the session nonce (ask for 48 bytes or fewer:
  the fTPM's TPM2B_DATA);
- with `ek-cert` and an EK CA in the trust anchor, the CA issued the
  certificate, and it certifies `ek-pub`.

`FIRME_RDV3_PLATFORM`: hardware 2; instance identity 2 for a secured or
non-platform-RoT debug lifecycle, else 96; configuration 2 when the platform
config matches its reference value, 32 when not; executables 2 when every
software component but `FTPM_EK` and `FTPM_AK` matches one, 33 when not.

`FIRME_RDV3_LAUNCH`: instance identity 2; executables 96 when the event log
does not replay to the quoted PCRs, else 2 when the quote's PCR digest matches
its reference value, 33 when not; configuration, with an event log, 2 when
every configuration event (the DCE's DEBUG_CONFIG and NONSECURE_CONFIG, and the
kernel's events, which the NVIDIA arm64 DRTM kernel does not log) with
reference values matches one, 96 when not. With no reference values, a claim
has no value (0).

## Reference values

CoRIM profile `tag:3mdeb.com,2026:firme-rdv3/corim#1.0.0`, as OSFV's
`lib/firme_rdv3_corim.py` makes it from the evidence of a reference boot (trust
on first use):

- trust anchor: environment class = implementation ID (bytes), instance =
  instance ID (UEID); keys: the IAK (`pkix-base64-key`) and optionally the EK
  CA (`pkix-base64-cert`);
- reference values: environment class = implementation ID; measurements keyed
  `platform-config` (raw value), `sw-component` (digest, name = software type),
  `pcr-digest` (digest) and `launch-event` (name = Arm event type or kernel
  event description, digests).

## Build and test

Copy `firme` and `firme-rdv3` to `scheme/` of a Veraison services checkout
(OSFV's `scripts/veraison.sh deploy -s firme=... -s firme-rdv3=...` does it):

```bash
go test ./scheme/firme-rdv3/
```

`testdata/fvp` holds the evidence of one FVP boot, from firmware before TF-A
0037, for the parsers, the signatures and the replay.
