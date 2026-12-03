package releasedeploy

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestTargetVerifierBindsOnlyTheSelectedProgram(t *testing.T) {
	dir := t.TempDir()
	program := filepath.Join(dir, "loom")
	body := []byte("#!/bin/sh\nprintf '%s\\n' \"$1\"\n")
	if err := os.WriteFile(program, body, 0755); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(body))
	options := Options{TargetVerifier: "sha256:" + digest}
	script := "set -eu\n" + options.targetVerifierScript() + "loom release\n"
	script = strings.ReplaceAll(script, filepath.Join("/usr/local/lib/loom-client/releases", digest, "loom"), program)
	out, err := exec.Command("sh", "-c", script).Output()
	if err != nil || string(out) != "release\n" {
		t.Fatalf("pinned program: %q, %v", out, err)
	}
	if err := os.WriteFile(program, append(body, '\n'), 0755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sh", "-c", script).Output(); err == nil || len(out) != 0 {
		t.Fatalf("changed program executed: %q, %v", out, err)
	}
	if strings.Contains((Options{}).keyedScript("loom release", dir), "loom()") {
		t.Fatal("default installed command was replaced without a digest")
	}
	if err := Publish(context.Background(), Options{TargetVerifier: "../loom"}); err == nil || !strings.Contains(err.Error(), "canonical SHA-256") {
		t.Fatalf("invalid verifier coordinate: %v", err)
	}
}
