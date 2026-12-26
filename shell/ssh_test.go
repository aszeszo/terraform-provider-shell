// SPDX-License-Identifier: MPL-2.0

package shell

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// This loopback server checks the SSH protocol without executing any commands.
func TestSSHExec(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	server := &ssh.ServerConfig{NoClientAuth: true}
	server.AddHostKey(signer)
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("expected TCP listener")
	}
	done := make(chan struct{})
	defer func() { _ = listener.Close(); <-done }()
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Error(err)
			return
		}
		s, channels, requests, err := ssh.NewServerConn(conn, server)
		if err != nil {
			t.Error(err)
			return
		}
		defer s.Close()
		go ssh.DiscardRequests(requests)
		ch, ok := <-channels
		if !ok || ch.ChannelType() != "session" {
			t.Error("expected SSH session")
			return
		}
		channel, reqs, err := ch.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		defer channel.Close()
		req, ok := <-reqs
		var exec struct{ Command string }
		if !ok || req.Type != "exec" || ssh.Unmarshal(req.Payload, &exec) != nil || exec.Command != "/usr/bin/env sh -s" {
			t.Error("unexpected SSH command")
			return
		}
		if err := req.Reply(true, nil); err != nil {
			t.Error(err)
			return
		}
		data, err := io.ReadAll(channel)
		if err != nil || string(data) != probeScript {
			t.Error("SSH stdin mismatch", err)
			return
		}
		if _, err := io.WriteString(channel, `{"ok":true}`); err != nil {
			t.Error(err)
			return
		}
		if _, err := channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0})); err != nil {
			t.Error(err)
		}
	}()
	checkExec(t, &TransportConfig{Type: "ssh", SSH: &SSHTransportConfig{
		Host: addr.IP.String(), Port: int64(addr.Port), User: "test",
		AuthMethods: []string{"password"}, Password: "unused",
		KnownHosts: knownhosts.Line([]string{addr.String()}, signer.PublicKey()),
	}})
}
