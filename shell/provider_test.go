// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell_test

import (
	"testing"

	"github.com/aszeszo/terraform-provider-shell/shell"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

func testAccProtoV6ProviderFactories() map[string]func() (tfprotov6.ProviderServer, error) {
	return map[string]func() (tfprotov6.ProviderServer, error){
		"shell": providerserver.NewProtocol6WithError(shell.New("test")()),
	}
}

func testAccPreCheck(t *testing.T) {
	// No-op for local transport tests
}
