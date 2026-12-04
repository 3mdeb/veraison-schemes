// SPDX-FileCopyrightText: 2026 3mdeb <contact@3mdeb.com>
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"github.com/veraison/services/handler"
	"github.com/veraison/services/plugin"
	scheme "github.com/veraison/services/scheme/firme-rdv3"
)

func main() {
	handler.RegisterSchemeImplementation(scheme.Descriptor, scheme.NewImplementation())
	plugin.Serve()
}
