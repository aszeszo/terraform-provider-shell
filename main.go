// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	_ "embed"
	"flag"
	"log"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/aszeszo/terraform-provider-shell/shell"
)

//go:embed version/VERSION
var version string

func main() {
	version = strings.TrimSpace(version)
	var debug bool

	flag.BoolVar(&debug, "debug", false, "set to true to run the provider with support for debuggers like delve")
	flag.Parse()

	err := providerserver.Serve(context.Background(), shell.New(version), providerserver.ServeOpts{
		Address:         "registry.terraform.io/aszeszo/shell",
		Debug:           debug,
		ProtocolVersion: 6,
	})
	if err != nil {
		log.Fatal(err)
	}
}
