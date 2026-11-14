package control

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type demoSSHServer struct {
	address  string
	key      ssh.PublicKey
	auth     atomic.Int32
	commands atomic.Int32
}

func openDemoSSHServer(t *testing.T, authorized ssh.PublicKey, execute func([]byte) ([]byte, []byte, uint32), extraKeys ...ssh.Signer) *demoSSHServer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &demoSSHServer{address: listener.Addr().String(), key: signer.PublicKey()}
	config := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		server.auth.Add(1)
		if meta.User() != "root" || !bytes.Equal(key.Marshal(), authorized.Marshal()) {
			return nil, os.ErrPermission
		}
		return nil, nil
	}}
	config.AddHostKey(signer)
	for _, key := range extraKeys {
		config.AddHostKey(key)
	}
	var mu sync.Mutex
	connections := map[net.Conn]bool{}
	var workers sync.WaitGroup
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			connections[raw] = true
			mu.Unlock()
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { raw.Close(); mu.Lock(); delete(connections, raw); mu.Unlock() }()
				conn, channels, requests, err := ssh.NewServerConn(raw, config)
				if err != nil {
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(requests)
				for incoming := range channels {
					if incoming.ChannelType() != "session" {
						incoming.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					channel, requests, err := incoming.Accept()
					if err != nil {
						return
					}
					for request := range requests {
						var command struct{ Command string }
						if request.Type != "exec" || ssh.Unmarshal(request.Payload, &command) != nil || command.Command != enrollmentSSHShell {
							request.Reply(false, nil)
							continue
						}
						server.commands.Add(1)
						request.Reply(true, nil)
						input, err := io.ReadAll(io.LimitReader(channel, 1<<20))
						if err != nil {
							channel.Close()
							break
						}
						out, stderr, status := execute(input)
						channel.Write(out)
						channel.Stderr().Write(stderr)
						channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
						channel.Close()
						break
					}
				}
			}()
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		<-accepted
		mu.Lock()
		for connection := range connections {
			connection.Close()
		}
		mu.Unlock()
		workers.Wait()
	})
	return server
}

func TestEnrollmentSSHActualKeysPinningStdinAndOutputBoundary(t *testing.T) {
	server, _, _, _, _, _ := enrollmentAuthorityFixture(t)
	root := server.Runtime.Authority.root
	identity, err := PrepareEnrollmentSSHKey(root)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(root, "ssh-install.key"))
	if err != nil {
		t.Fatal(err)
	}
	again, err := PrepareEnrollmentSSHKey(root)
	if err != nil || again != identity {
		t.Fatal("explicit retry changed key", err)
	}
	after, _ := os.ReadFile(filepath.Join(root, "ssh-install.key"))
	if !bytes.Equal(before, after) {
		t.Fatal("preparation replaced key")
	}
	if info, _ := os.Stat(filepath.Join(root, "ssh-install.key")); info.Mode().Perm() != 0600 {
		t.Fatal("installation key not protected")
	}
	authorized, _ := parseSSHKey(identity.PublicKey)
	var input []byte
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := ssh.NewSignerFromKey(other)
	if err != nil {
		t.Fatal(err)
	}
	remote := openDemoSSHServer(t, authorized, func(body []byte) ([]byte, []byte, uint32) {
		input = body
		if string(body) == "demo large output" {
			return bytes.Repeat([]byte{'a'}, 65<<10), nil, 0
		}
		return []byte("demo accepted\n"), nil, 0
	}, otherSigner)
	host, port, _ := net.SplitHostPort(remote.address)
	number, _ := strconv.Atoi(port)
	target := SSHConnection{Host: host, Port: number, User: "root", HostKey: sshKeyInfo(remote.key).PublicKey, ClientKey: identity.PublicKey}
	executor := NewEnrollmentSSH(root)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	observed, err := executor.Probe(ctx, target)
	if err != nil || observed != sshKeyInfo(otherSigner.PublicKey()) {
		t.Fatal("host key discovery failed", err)
	}
	if remote.auth.Load() != 0 || remote.commands.Load() != 0 {
		t.Fatal("unconfirmed discovery authenticated or executed")
	}
	// Pinning the other valid key must choose that algorithm, rather than fail
	// merely because this server also offers a preferred ECDSA host key.
	out, err := executor.Run(ctx, target, "demo original invitation on stdin\n")
	if err != nil || string(out) != "demo accepted\n" || string(input) != "demo original invitation on stdin\n" {
		t.Fatal("actual key authentication or stdin delivery failed", err)
	}
	count := remote.auth.Load()
	changed := target
	changed.HostKey = demoSSHConnection().HostKey
	if _, err = executor.Run(ctx, changed, "demo"); err == nil || sshErrorCode(err) != "host_key_changed" || remote.auth.Load() != count {
		t.Fatal("changed host key reached authentication", err)
	}
	changed = target
	changed.ClientKey = demoSSHConnection().ClientKey
	if _, err = executor.Run(ctx, changed, "demo"); err == nil || sshErrorCode(err) != "ssh_install_key_changed" || remote.auth.Load() != count {
		t.Fatal("execution silently changed client key", err)
	}
	changed = target
	changed.User = "demo-other"
	if _, err = executor.Run(ctx, changed, "demo"); err == nil || sshErrorCode(err) != "authentication_failed" {
		t.Fatal("authentication rejection was hidden", err)
	}
	if large, err := executor.Run(ctx, target, "demo large output"); err == nil || sshErrorCode(err) != "readback_exceeds_limit" {
		t.Fatal("unbounded target output accepted", len(large), err)
	}
	if err = os.Chmod(filepath.Join(root, "ssh-install.key"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = executor.Identity(); err == nil {
		t.Fatal("unprotected key consumed")
	}
}

func TestEnrollmentSSHMissingKeyIsReadOnlyAndHandshakeCancellation(t *testing.T) {
	root := t.TempDir()
	executor := NewEnrollmentSSH(root)
	if _, err := executor.Identity(); err == nil {
		t.Fatal("missing key accepted")
	}
	if _, err := os.Lstat(filepath.Join(root, "ssh-install.key")); !os.IsNotExist(err) {
		t.Fatal("read created key")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err == nil {
			defer conn.Close()
			io.Copy(io.Discard, conn)
		}
	}()
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	number, _ := strconv.Atoi(port)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err = executor.Probe(ctx, SSHConnection{Host: host, Port: number, User: "root"}); err == nil || time.Since(start) > time.Second {
		t.Fatal("SSH handshake did not honor cancellation", err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancelled SSH connection remained open")
	}
}

func TestEnrollmentSSHPreparationCannotReplaceMissingInvitedKey(t *testing.T) {
	server, _, _, _, _, _ := enrollmentAuthorityFixture(t, func(v *Invite) {
		v.Medium = "ssh"
		v.Responsibilities = []string{"access", "forward"}
		v.SSHConnection = demoSSHConnection()
	})
	root := server.Runtime.Authority.root
	if _, err := PrepareEnrollmentSSHKey(root); err == nil {
		t.Fatal("explicit preparation replaced a key fixed by an existing invitation")
	}
	if _, err := os.Lstat(filepath.Join(root, "ssh-install.key")); !os.IsNotExist(err) {
		t.Fatal("refused preparation still created a key")
	}
}
