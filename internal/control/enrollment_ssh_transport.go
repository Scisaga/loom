package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// SSHConnection is an immutable delivery value inside the original Invite.
// It contains public keys, never credentials or local execution references.
type SSHConnection struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	User      string `json:"user"`
	HostKey   string `json:"host_key"`
	ClientKey string `json:"client_key"`
}

var sshUser = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)

func (target SSHConnection) validateAddress() error {
	addr, err := netip.ParseAddr(target.Host)
	if err != nil || addr.Zone() != "" || addr.Is4In6() || addr.String() != target.Host || target.Port < 1 || target.Port > 65535 || !sshUser.MatchString(target.User) {
		return errors.New("invalid SSH IP, port or user")
	}
	return nil
}

func parseSSHKey(value string) (ssh.PublicKey, error) {
	if len(value) > 8192 {
		return nil, errors.New("SSH public key exceeds the input boundary")
	}
	key, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(value))
	if err != nil {
		return nil, errors.New("invalid SSH public key")
	}
	_, certificate := key.(*ssh.Certificate)
	if certificate || comment != "" || len(options) != 0 || len(rest) != 0 || strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n") != value {
		return nil, errors.New("SSH public key must be one canonical raw key")
	}
	return key, nil
}

func (target SSHConnection) Validate() error {
	if err := target.validateAddress(); err != nil {
		return err
	}
	if _, err := parseSSHKey(target.HostKey); err != nil {
		return err
	}
	_, err := parseSSHKey(target.ClientKey)
	return err
}

func (target SSHConnection) sameAddress(other SSHConnection) bool {
	return target.Host == other.Host && target.Port == other.Port && target.User == other.User
}

type SSHKeyInfo struct {
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
}

func sshKeyInfo(key ssh.PublicKey) SSHKeyInfo {
	return SSHKeyInfo{PublicKey: strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n"), Fingerprint: ssh.FingerprintSHA256(key)}
}

// EnrollmentSSHExecutor has no alias lookup, local-shell shortcut or job store.
type EnrollmentSSHExecutor interface {
	Identity() (SSHKeyInfo, error)
	Probe(context.Context, SSHConnection) (SSHKeyInfo, error)
	Run(context.Context, SSHConnection, string) ([]byte, error)
}

type enrollmentSSH struct{ keyPath string }

func NewEnrollmentSSH(root string) EnrollmentSSHExecutor {
	return &enrollmentSSH{keyPath: filepath.Join(root, "ssh-install.key")}
}

func (executor *enrollmentSSH) signer() (ssh.Signer, error) {
	body, err := readProtectedControlFile(executor.keyPath)
	if err != nil {
		return nil, &enrollmentSSHFailure{code: "ssh_install_key_unavailable"}
	}
	block, rest := pem.Decode(body)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, &enrollmentSSHFailure{code: "ssh_install_key_unavailable"}
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok || len(key) != ed25519.PrivateKeySize {
		return nil, &enrollmentSSHFailure{code: "ssh_install_key_unavailable"}
	}
	return ssh.NewSignerFromKey(key)
}

func (executor *enrollmentSSH) Identity() (SSHKeyInfo, error) {
	signer, err := executor.signer()
	if err != nil {
		return SSHKeyInfo{}, err
	}
	return sshKeyInfo(signer.PublicKey()), nil
}

// PrepareEnrollmentSSHKey only creates an absent key. It never overwrites a
// missing/corrupt historical identity on behalf of a GET or installation retry.
func PrepareEnrollmentSSHKey(root string) (SSHKeyInfo, error) {
	config, err := LoadNodeConfig(root)
	if err != nil {
		return SSHKeyInfo{}, err
	}
	executor := NewEnrollmentSSH(root).(*enrollmentSSH)
	if _, err := os.Lstat(executor.keyPath); !errors.Is(err, os.ErrNotExist) {
		return executor.Identity()
	}
	// Existing immutable invitations already fix this control's public key.
	// Missing its private half is a restore operation, never initialization.
	entries, err := os.ReadDir(filepath.Join(root, "materials"))
	if err != nil {
		return SSHKeyInfo{}, err
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		body, err := readProtectedControlFile(filepath.Join(root, "materials", entry.Name()))
		if err != nil {
			return SSHKeyInfo{}, err
		}
		material, err := DecodeMaterial(body)
		if err != nil {
			return SSHKeyInfo{}, err
		}
		if invite, ok := material.Payload.(Invite); ok && invite.IssuerControlID == config.ControlID && invite.SSHConnection != nil {
			return SSHKeyInfo{}, errors.New("existing SSH invitations require restoring the original installation key")
		}
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SSHKeyInfo{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return SSHKeyInfo{}, err
	}
	if err := putControlBytes(executor.keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
		return SSHKeyInfo{}, err
	}
	return executor.Identity()
}

type enrollmentSSHFailure struct {
	code string
	exit int
}

func (failure *enrollmentSSHFailure) Error() string             { return failure.code }
func (failure *enrollmentSSHFailure) SSHFailure() (string, int) { return failure.code, failure.exit }

func sshDial(ctx context.Context, target SSHConnection, config *ssh.ClientConfig) (*ssh.Client, error) {
	address := net.JoinHostPort(target.Host, strconv.Itoa(target.Port))
	conn, err := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, &enrollmentSSHFailure{code: "connection_unconfirmed"}
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	deadline := time.Now().Add(20 * time.Second)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	conn.SetDeadline(deadline)
	c, channels, requests, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		stop()
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	client := ssh.NewClient(c, channels, requests)
	// Keep cancellation attached for the complete session, and release the
	// callback after the underlying connection closes.
	go func() { client.Wait(); stop() }()
	return client, nil
}

var errSSHKeyObserved = errors.New("SSH host key observed before authentication")

func (executor *enrollmentSSH) Probe(ctx context.Context, target SSHConnection) (SSHKeyInfo, error) {
	if err := target.validateAddress(); err != nil {
		return SSHKeyInfo{}, err
	}
	var observed SSHKeyInfo
	_, err := sshDial(ctx, target, &ssh.ClientConfig{User: target.User, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		observed = sshKeyInfo(key)
		return errSSHKeyObserved
	}})
	if !errors.Is(err, errSSHKeyObserved) || observed.PublicKey == "" {
		return SSHKeyInfo{}, &enrollmentSSHFailure{code: "connection_unconfirmed"}
	}
	if _, err := parseSSHKey(observed.PublicKey); err != nil {
		return SSHKeyInfo{}, &enrollmentSSHFailure{code: "host_key_unsupported"}
	}
	return observed, nil
}

type sshBoundedOutput struct {
	body     bytes.Buffer
	exceeded bool
	close    func() error
}

func (out *sshBoundedOutput) Write(body []byte) (int, error) {
	if len(body) > (64<<10)-out.body.Len() {
		out.exceeded = true
		if out.close != nil {
			out.close()
		}
		return 0, errors.New("SSH output exceeds readback boundary")
	}
	return out.body.Write(body)
}

const enrollmentSSHShell = `if [ "$(id -u)" -eq 0 ]; then exec sh -s; else exec sudo -n sh -c 'SSH_CONNECTION=$1; export SSH_CONNECTION; exec sh -s' loom-install "${SSH_CONNECTION-}"; fi`

func (executor *enrollmentSSH) Run(ctx context.Context, target SSHConnection, script string) ([]byte, error) {
	if err := target.Validate(); err != nil {
		return nil, err
	}
	signer, err := executor.signer()
	if err != nil {
		return nil, err
	}
	if sshKeyInfo(signer.PublicKey()).PublicKey != target.ClientKey {
		return nil, &enrollmentSSHFailure{code: "ssh_install_key_changed"}
	}
	pinned, _ := parseSSHKey(target.HostKey)
	algorithms := []string{}
	for _, algorithm := range ssh.SupportedAlgorithms().HostKeys {
		kind := algorithm
		if algorithm == ssh.KeyAlgoRSASHA256 || algorithm == ssh.KeyAlgoRSASHA512 {
			kind = ssh.KeyAlgoRSA
		}
		if kind == pinned.Type() {
			algorithms = append(algorithms, algorithm)
		}
	}
	if len(algorithms) == 0 {
		return nil, &enrollmentSSHFailure{code: "host_key_unsupported"}
	}
	wrongHost := false
	client, err := sshDial(ctx, target, &ssh.ClientConfig{User: target.User, HostKeyAlgorithms: algorithms, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if sshKeyInfo(key).PublicKey != target.HostKey {
			wrongHost = true
			return errors.New("SSH host key differs")
		}
		return nil
	}})
	if err != nil {
		code := "connection_unconfirmed"
		if wrongHost {
			code = "host_key_changed"
		} else if strings.Contains(err.Error(), "unable to authenticate") {
			code = "authentication_failed"
		}
		return nil, &enrollmentSSHFailure{code: code}
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return nil, &enrollmentSSHFailure{code: "connection_interrupted"}
	}
	defer session.Close()
	output, stderr := &sshBoundedOutput{close: client.Close}, &sshBoundedOutput{close: client.Close}
	session.Stdin, session.Stdout, session.Stderr = strings.NewReader(script), output, stderr
	err = session.Run(enrollmentSSHShell)
	if ctx.Err() != nil {
		return nil, &enrollmentSSHFailure{code: "connection_interrupted"}
	}
	if output.exceeded || stderr.exceeded {
		return nil, &enrollmentSSHFailure{code: "readback_exceeds_limit"}
	}
	if err != nil {
		var exit *ssh.ExitError
		if errors.As(err, &exit) {
			code := sshInstallerErrorCode(stderr.body.String())
			return nil, &enrollmentSSHFailure{code: code, exit: exit.ExitStatus()}
		}
		if !errors.Is(err, io.EOF) {
			return nil, &enrollmentSSHFailure{code: "connection_interrupted"}
		}
		return nil, &enrollmentSSHFailure{code: "connection_unconfirmed"}
	}
	return output.body.Bytes(), nil
}

func sshInstallerErrorCode(stderr string) string {
	for _, reason := range []struct{ text, code string }{
		{"This installer requires Linux.", "target_requires_linux"},
		{"The target architecture is unsupported.", "target_architecture_unsupported"},
		{"This release has no verified package for the target architecture.", "target_package_unavailable"},
		{"Required installation tool is missing.", "target_tool_missing"},
		{"sudo:", "target_privilege_required"},
		{"No distribution root supplied the verified installer.", "target_installer_unavailable"},
		{"No distribution root supplied the verified package.", "target_package_unavailable"},
		{"another Linux installation is running", "target_installation_running"},
		{"enrollment has not completed; activation withheld", "target_enrollment_incomplete"},
		{"exact service process and current authenticated runtime were not read back", "target_runtime_unconfirmed"},
	} {
		if strings.Contains(stderr, reason.text) {
			return reason.code
		}
	}
	return "target_command_failed"
}
