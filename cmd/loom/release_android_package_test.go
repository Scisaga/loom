package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"loom/internal/androidrelease"
)

func TestAndroidOutputNewRetryAndConflict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "demo-application.apk")
	body := []byte("demo-signed-application")
	for range 2 {
		if err := writeReleaseOutput(path, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeReleaseOutput(path, []byte("demo-other-application")); err == nil {
		t.Fatal("different application replaced original output")
	}
	actual, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(body, actual) {
		t.Fatal("original application bytes were changed")
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Fatal("packaging temporary files were retained")
	}
}

func TestAndroidPackagingRequiresExactUpgradeTarget(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	dir := filepath.Join(root, "scripts", "client-cost")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	app := androidrelease.APKMetadata{Commit: strings.Repeat("a", 40), VersionCode: 7, VersionName: "demo-app"}
	hash := strings.Repeat("c", 64)
	check := func(program string) error {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "release.py"), []byte(program), 0600); err != nil {
			t.Fatal(err)
		}
		return checkAndroidReview(t.Context(), root, app, "sha256:"+hash)
	}
	prefix := "import sys\nassert sys.argv[1:] == ['check', 'android']\n"
	line := app.Commit + " demo-app 7 " + hash
	if err := check(prefix + "print('" + line + "')"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(line, hash, strings.Repeat("d", 64), 1),
		strings.Replace(line, app.Commit, strings.Repeat("e", 40), 1),
		strings.Replace(line, "demo-app", "demo-app-dev", 1),
		strings.Replace(line, " 7 ", " 6 ", 1),
	} {
		if check(prefix+"print('"+bad+"')") == nil {
			t.Fatal("accepted a different application than the upgrade target")
		}
	}
	if check(prefix+"print('"+line+"')\nsys.exit(1)") == nil {
		t.Fatal("ignored failed review")
	}
}
