<!--
SPDX-FileCopyrightText: 2026 3mdeb <contact@3mdeb.com>

SPDX-License-Identifier: Apache-2.0
-->

Evidence of one boot of the RD-V3 FVP (drtm-poc, TF-A without 0037/0038, so
the token has no FTPM_EK/FTPM_AK components and the AK is tpm2_createak's),
from `firme-tpm-evidence.sh keys`, `quote` and `pat`: `nonce.bin` the nonce,
`iak.pem` the CPAK of `verify-drtm-evidence.py cpak` (RSE dummy GUK),
`ek-ca.crt` the drtm-poc test EK CA. Test keys only.
