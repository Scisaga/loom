package control

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func demoSSHConnection() *SSHConnection {
	key := func(label string) string {
		seed := sha256.Sum256([]byte(label))
		signer, _ := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
		return sshKeyInfo(signer.PublicKey()).PublicKey
	}
	return &SSHConnection{Host: "192.0.2.10", Port: 22, User: "root", HostKey: key("demo SSH host"), ClientKey: key("demo SSH installer")}
}
func sshKeyInfoForDemo(value string) SSHKeyInfo { key, _ := parseSSHKey(value); return sshKeyInfo(key) }

func TestSSHInvitationPreservesHistoricalBytesAndRejectsNewAliasWrites(t *testing.T) {
	server, invite, _, _, _, _ := enrollmentAuthorityFixture(t, func(v *Invite) { v.Responsibilities = []string{"access", "forward"}; v.Medium = "ssh" })
	original, err := server.Runtime.Authority.Invite(invite.ID)
	if err != nil {
		t.Fatal(err)
	}
	key, err := server.Config.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	checkOriginal := func(material Material) {
		t.Helper()
		body, _, err := EncodeMaterial(material)
		if err != nil {
			t.Fatal(err)
		}
		read, err := DecodeMaterial(body)
		if err != nil {
			t.Fatal(err)
		}
		again, _, err := EncodeMaterial(read)
		if err != nil || !bytes.Equal(body, again) || VerifyMaterial(read, key.Public().(ed25519.PublicKey)) != nil {
			t.Fatal("historical signed bytes changed", err)
		}
	}
	checkOriginal(original)
	// Construct an original historical signature, bypassing the current writer.
	invite.SSHTarget = "demo-target"
	original.Payload = invite
	original.Signature = ""
	body, err := CanonicalEncode(original.contractObject(false))
	if err != nil {
		t.Fatal(err)
	}
	original.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, append([]byte(materialDomain), body...)))
	checkOriginal(original)
	if _, err := SignMaterial(original, key); err == nil {
		t.Fatal("current writer reissued a deployment alias")
	}
	invite.SSHTarget = ""
	invite.SSHConnection = demoSSHConnection()
	original.Payload = invite
	current, err := SignMaterial(original, key)
	if err != nil {
		t.Fatal(err)
	}
	checkOriginal(current)
	invite.SSHTarget = "demo-target"
	if invite.Validate() == nil {
		t.Fatal("accepted ambiguous alias and direct connection")
	}
	invite.SSHTarget = ""
	invite.Medium = "sh"
	if invite.Validate() == nil {
		t.Fatal("shell invite acquired SSH connection")
	}
}

func TestSSHConnectionRejectsNoncanonicalCoordinatesAndKeys(t *testing.T) {
	good := *demoSSHConnection()
	if good.Validate() != nil {
		t.Fatal("valid demo connection rejected")
	}
	ipv6 := good
	ipv6.Host = "2001:db8::1"
	if ipv6.Validate() != nil {
		t.Fatal("canonical IPv6 rejected")
	}
	for _, change := range []func(*SSHConnection){
		func(v *SSHConnection) { v.Host = "demo-target.example" }, func(v *SSHConnection) { v.Host = "2001:0db8::1" }, func(v *SSHConnection) { v.Host = "2001:db8::1%demo" }, func(v *SSHConnection) { v.Host = "::ffff:192.0.2.10" },
		func(v *SSHConnection) { v.Port = 0 }, func(v *SSHConnection) { v.Port = 65536 }, func(v *SSHConnection) { v.User = "-oProxyCommand=demo" }, func(v *SSHConnection) { v.User = "demo;true" },
		func(v *SSHConnection) { v.HostKey += " demo" }, func(v *SSHConnection) { v.HostKey += "\n" }, func(v *SSHConnection) { v.HostKey = "restrict " + v.HostKey }, func(v *SSHConnection) { v.HostKey += "\n" + v.ClientKey },
		func(v *SSHConnection) { v.ClientKey = "" }, func(v *SSHConnection) { v.ClientKey = strings.Repeat("a", 8193) },
	} {
		bad := good
		change(&bad)
		if bad.Validate() == nil {
			t.Fatal("accepted noncanonical SSH connection")
		}
	}
	body, err := CanonicalEncode(good)
	if err != nil {
		t.Fatal(err)
	}
	var read SSHConnection
	if DecodeCanonical(body, &read, ContractDecodeLimits{MaxBytes: 20 << 10, MaxDepth: 2, MaxItems: 16}) != nil || read != good {
		t.Fatal("direct connection lost canonical round trip")
	}
}
