// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"context"
	"sync"
	"time"

	"github.com/moby/moby/client"
)

// ProviderData is passed to resources/data sources via Configure.
type ProviderData struct {
	openTarget           func(context.Context) (Transport, error)
	Environment          map[string]string
	SensitiveEnvironment map[string]string
	Interpreter          []string
	Transport            *TransportConfig
	Gate                 chan struct{}
	Timeout              time.Duration
}

// Cache only the configured provider client. Resolve the target again for
// each operation, and never share clients between aliases or overrides.
func (pd *ProviderData) prepareClient() {
	if pd.Transport == nil {
		return
	}
	switch pd.Transport.Type {
	case "kubernetes":
		cfg := pd.Transport.Kubernetes
		get := sync.OnceValues(func() (*kubeClient, error) { return kubernetesClient(cfg) })
		pd.openTarget = func(ctx context.Context) (Transport, error) {
			c, err := get()
			if err != nil {
				return nil, err
			}
			return c.target(ctx, *cfg)
		}
	case "docker":
		cfg := pd.Transport.Docker
		get := sync.OnceValues(func() (*client.Client, error) { return dockerClient(cfg) })
		pd.openTarget = func(ctx context.Context) (Transport, error) {
			c, err := get()
			if err != nil {
				return nil, err
			}
			return dockerTarget(ctx, c, *cfg, true)
		}
	}
}
