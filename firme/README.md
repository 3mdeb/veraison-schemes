<!--
SPDX-FileCopyrightText: 2026 3mdeb <contact@3mdeb.com>

SPDX-License-Identifier: Apache-2.0
-->

# firme: shared code of Veraison schemes for FIRME attestation

A Go library for [Veraison] attestation schemes that appraise Arm FIRME
attestation ([DEN0149]) of a platform with an Arm DRTM launch ([DEN0113]). It
holds what does not depend on the token's vendor, so a scheme for the Arm
RD-V3 FVP and one for a vendor's platform share it. It is a library, not a
scheme: it registers no media type, no CoRIM profile and no plugin.

| File          | What it gives                                                                                                                                                                                        |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `eventlog.go` | the DRTM event log, a TCG crypto-agile log: its parser, the DCE's and the kernel's events, the DLME event, register folds, and the matching of kernel events against reference values by description |
| `evidence.go` | the CBOR CMW collection ([draft-ietf-rats-msg-wrap]) that carries a token with the event log of the same boot                                                                                        |
| `claims.go`   | the CCA platform token's claim keys, COSE_Sign1 decoding and verification, software components (2399), EC keys, the security lifecycle (2395) and its instance identity claim                        |
| `corim.go`    | reading CoRIM measurements, and the appraisal of a CCA platform token's configuration and software components against reference values                                                               |

A scheme adds the token's layout, its trust anchor, its submods and its CoRIM
profile and measurement keys.

## Build and test

The package goes to `scheme/firme` of a Veraison services checkout, as
`github.com/veraison/services/scheme/firme`, next to the schemes that import
it; add `SUBDIR += firme` to `scheme/Makefile` for `make test` to cover it.
The tests build their logs, collections and tokens themselves:

```bash
go test ./scheme/firme/
```

[den0113]: https://developer.arm.com/documentation/den0113/latest
[den0149]: https://developer.arm.com/documentation/den0149/latest
[draft-ietf-rats-msg-wrap]: https://datatracker.ietf.org/doc/draft-ietf-rats-msg-wrap/
[veraison]: https://github.com/veraison/services
