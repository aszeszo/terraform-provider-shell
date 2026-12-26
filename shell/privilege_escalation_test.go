// Copyright (c) 2024 aszeszo
// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"os/exec"
	"strings"
	"testing"
)

func TestWrapWithPrivilegeEscalation_Nil(t *testing.T) {
	in := "echo hi\n"
	if got := wrapWithPrivilegeEscalation(in, nil); got != in {
		t.Errorf("nil cfg should return script unchanged; got %q", got)
	}
}

func TestWrapWithPrivilegeEscalation_Sudo(t *testing.T) {
	out := wrapWithPrivilegeEscalation("echo hi\n", &PrivilegeEscalationConfig{Sudo: true, PreserveEnv: true})
	if !strings.Contains(out, "sudo -E -n -- /usr/bin/env sh") {
		t.Errorf("expected sudo invocation; got:\n%s", out)
	}
	if !strings.Contains(out, "echo hi") {
		t.Errorf("expected inner script preserved; got:\n%s", out)
	}
	checkShellSyntax(t, out)
}

func TestWrapWithPrivilegeEscalation_SudoUser(t *testing.T) {
	out := wrapWithPrivilegeEscalation("echo hi\n", &PrivilegeEscalationConfig{Sudo: true, SudoUser: "deploy", PreserveEnv: true})
	if !strings.Contains(out, "-u 'deploy'") {
		t.Errorf("expected -u 'deploy'; got:\n%s", out)
	}
	if !strings.Contains(out, "-n") {
		t.Fatal("expected non-interactive sudo")
	}
	checkShellSyntax(t, out)
}

func TestWrapWithPrivilegeEscalation_Doas(t *testing.T) {
	out := wrapWithPrivilegeEscalation("echo hi\n", &PrivilegeEscalationConfig{Doas: true, DoasUser: "ops"})
	if !strings.Contains(out, "doas -n -u 'ops' -- /usr/bin/env sh") {
		t.Errorf("expected doas invocation; got:\n%s", out)
	}
	checkShellSyntax(t, out)
}

func TestWrapWithPrivilegeEscalation_Su(t *testing.T) {
	out := wrapWithPrivilegeEscalation("echo hi\n", &PrivilegeEscalationConfig{SuUser: "root"})
	if !strings.Contains(out, "su 'root' -c '/usr/bin/env sh'") {
		t.Errorf("expected su invocation; got:\n%s", out)
	}
	checkShellSyntax(t, out)
}

func TestEmbeddedScripts_PosixSyntax(t *testing.T) {
	scripts := map[string]string{
		"DefaultFileScript":              DefaultFileScript,
		"DefaultDirectoryScript":         DefaultDirectoryScript,
		"DefaultSymlinkScript":           DefaultSymlinkScript,
		"DefaultFileReadScript":          DefaultFileReadScript,
		"DefaultDirectoryReadScript":     DefaultDirectoryReadScript,
		"DefaultSymlinkReadScript":       DefaultSymlinkReadScript,
		"DefaultSensitiveFileReadScript": DefaultSensitiveFileReadScript,
	}
	for name, body := range scripts {
		t.Run(name, func(t *testing.T) {
			checkShellSyntax(t, body)
		})
	}
}

func checkShellSyntax(t *testing.T, script string) {
	t.Helper()
	// Run through `sh -n` (always present) and, if available, `dash -n`
	// for stricter POSIX validation. dash rejects bash-isms (arrays,
	// `[[ ]]`, `function`, etc.) that some sh implementations silently
	// accept.
	shells := []string{"sh"}
	if _, err := exec.LookPath("dash"); err == nil {
		shells = append(shells, "dash")
	}
	for _, sh := range shells {
		cmd := exec.Command(sh, "-n")
		cmd.Stdin = strings.NewReader(script)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s -n rejected script: %v\noutput: %s\nscript:\n%s", sh, err, out, script)
		}
	}
}
