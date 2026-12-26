// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/kubernetes/scheme"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	_ "k8s.io/client-go/plugin/pkg/client/auth" // Register kubeconfig authentication providers.
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/remotecommand"
	"k8s.io/client-go/util/exec"
	"k8s.io/streaming/pkg/httpstream"
)

// KubernetesTransport executes scripts inside Kubernetes pods.
type KubernetesTransport struct {
	cfg        *KubernetesTransportConfig
	clientset  coreclient.CoreV1Interface
	restConfig *rest.Config
	pod        string
	podUID     string
}

type kubeClient struct {
	core      coreclient.CoreV1Interface
	config    *rest.Config
	namespace string
}

func expandHome(p string) (string, error) {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if p == "~" {
		return home, nil
	}
	return filepath.Join(home, p[2:]), nil
}

func kubernetesClient(cfg *KubernetesTransportConfig) (*kubeClient, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	paths := slices.Clone(cfg.ConfigPaths)
	if cfg.ConfigPath != "" {
		paths = []string{cfg.ConfigPath}
	}
	if len(paths) == 0 {
		if path := os.Getenv("KUBE_CONFIG_PATH"); path != "" {
			paths = []string{path}
		} else {
			paths = filepath.SplitList(os.Getenv("KUBE_CONFIG_PATHS"))
		}
	}
	for i, p := range paths {
		expanded, err := expandHome(p)
		if err != nil {
			return nil, err
		}
		if fi, err := os.Stat(expanded); err != nil || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("kubeconfig path %d is missing or not a regular file", i+1)
		}
		paths[i] = expanded
	}
	if len(paths) == 1 {
		rules.ExplicitPath = paths[0]
	} else if len(paths) > 1 {
		rules.Precedence = paths
	}
	overrides := &clientcmd.ConfigOverrides{}
	overrides.CurrentContext = cmp.Or(cfg.ConfigContext, os.Getenv("KUBE_CTX"))
	overrides.Context.Cluster = cmp.Or(cfg.ConfigContextCluster, os.Getenv("KUBE_CTX_CLUSTER"))
	overrides.Context.AuthInfo = cmp.Or(cfg.ConfigContextAuthInfo, os.Getenv("KUBE_CTX_AUTH_INFO"))
	overrides.Context.Namespace = cfg.Namespace
	var loader clientcmd.ClientConfig
	if len(paths) > 0 || os.Getenv("KUBECONFIG") != "" || overrides.CurrentContext != "" || overrides.Context.Cluster != "" || overrides.Context.AuthInfo != "" {
		// Explicit configuration must never silently fall back to in-cluster credentials.
		raw, err := rules.Load()
		if err != nil {
			return nil, fmt.Errorf("load kubeconfig: %w", err)
		}
		loader = clientcmd.NewNonInteractiveClientConfig(*raw, raw.CurrentContext, overrides, rules)
	} else {
		loader = clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides)
	}
	config, err := loader.ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("configure kubernetes: %w", err)
	}
	namespace, _, err := loader.Namespace()
	if err != nil {
		return nil, fmt.Errorf("resolve namespace: %w", err)
	}
	config.UserAgent = "terraform-provider-shell"
	core, err := coreclient.NewForConfig(config)
	if err != nil {
		return nil, err
	}
	return &kubeClient{core: core, config: config, namespace: namespace}, nil
}

func NewKubernetesTransport(ctx context.Context, cfg *KubernetesTransportConfig) (*KubernetesTransport, error) {
	if err := (&TransportConfig{Type: "kubernetes", Kubernetes: cfg}).validate(); err != nil {
		return nil, err
	}
	c, err := kubernetesClient(cfg)
	if err != nil {
		return nil, err
	}
	return c.target(ctx, *cfg)
}

func (c *kubeClient) target(ctx context.Context, cfg KubernetesTransportConfig) (*KubernetesTransport, error) {
	cfg.Shell = cmp.Or(cfg.Shell, "/usr/bin/env sh")
	cfg.Namespace = c.namespace
	pods := c.core.Pods(cfg.Namespace)
	var info *corev1.Pod
	if cfg.Pod != "" {
		var err error
		info, err = pods.Get(ctx, cfg.Pod, metav1.GetOptions{})
		if err != nil {
			return nil, fmt.Errorf("inspect pod: %w", err)
		}
	} else {
		selector, err := labels.Parse(cfg.PodLabel)
		if err != nil || selector.Empty() {
			return nil, fmt.Errorf("invalid pod label selector")
		}
		list, err := pods.List(ctx, metav1.ListOptions{LabelSelector: selector.String(), FieldSelector: "status.phase=Running"})
		if err != nil {
			return nil, fmt.Errorf("list pods: %w", err)
		}
		var matches []candidate
		var candidates []*corev1.Pod
		for i := range list.Items {
			pod := &list.Items[i]
			if pod.Status.Phase != corev1.PodRunning || pod.DeletionTimestamp != nil {
				continue
			}
			matches = append(matches, candidate{name: pod.Name, id: string(pod.UID), created: pod.CreationTimestamp.Time})
			candidates = append(candidates, pod)
		}
		index, err := chooseTarget(matches, cfg.Selection, "pod")
		if err != nil {
			return nil, err
		}
		info = candidates[index]
	}
	if info == nil || info.Status.Phase != corev1.PodRunning || info.DeletionTimestamp != nil || info.UID == "" {
		return nil, fmt.Errorf("no live running pod found")
	}
	if cfg.Container == "" {
		if len(info.Spec.Containers) != 1 {
			return nil, fmt.Errorf("set container explicitly for a multi-container pod")
		}
		cfg.Container = info.Spec.Containers[0].Name
	}
	if !slices.ContainsFunc(info.Spec.Containers, func(container corev1.Container) bool { return container.Name == cfg.Container }) {
		return nil, fmt.Errorf("container missing in selected pod")
	}
	return &KubernetesTransport{cfg: &cfg, clientset: c.core, restConfig: c.config, pod: info.Name, podUID: string(info.UID)}, nil
}

func (t *KubernetesTransport) Execute(ctx context.Context, script string) (string, string, int, error) {
	req := t.clientset.RESTClient().Post().
		Resource("pods").
		Name(t.pod).
		Namespace(t.cfg.Namespace).
		SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: t.cfg.Container,
			Command:   append(strings.Fields(t.cfg.Shell), "-s"),
			Stdin:     true,
			Stdout:    true,
			Stderr:    true,
			TTY:       false,
		}, scheme.ParameterCodec)

	spdy, err := remotecommand.NewSPDYExecutor(t.restConfig, "POST", req.URL())
	if err != nil {
		return "", "", -1, fmt.Errorf("failed to create SPDY executor: %w", err)
	}

	ws, err := remotecommand.NewWebSocketExecutor(t.restConfig, "GET", req.URL().String())
	if err != nil {
		return "", "", -1, err
	}
	executor, err := remotecommand.NewFallbackExecutor(ws, spdy, func(err error) bool { return httpstream.IsUpgradeFailure(err) || httpstream.IsHTTPSProxyError(err) })
	if err != nil {
		return "", "", -1, err
	}
	var stdoutBuf, stderrBuf outputBuffer
	err = executor.StreamWithContext(ctx, remotecommand.StreamOptions{
		Stdin:  strings.NewReader(script),
		Stdout: &stdoutBuf,
		Stderr: &stderrBuf,
	})

	if stdoutBuf.overflow || stderrBuf.overflow {
		return "", "", -1, fmt.Errorf("output too large")
	}
	stdout := stdoutBuf.String()
	stderr := stderrBuf.String()

	if err != nil {
		if exitErr, ok := err.(exec.CodeExitError); ok {
			return stdout, stderr, exitErr.Code, fmt.Errorf("script exited with code %d", exitErr.Code)
		}
		return stdout, stderr, -1, err
	}

	return stdout, stderr, 0, nil
}

func (t *KubernetesTransport) Close() error { return nil }
func (t *KubernetesTransport) Kind() string { return "kubernetes" }

func (t *KubernetesTransport) Identity() string {
	return strings.Join([]string{t.restConfig.Host, t.cfg.Namespace, t.pod, t.podUID, t.cfg.Container}, "\x00")
}
