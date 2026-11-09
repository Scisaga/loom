#!/usr/bin/env python3
"""Prepare a private API 33+ signature handoff without changing APK payloads.

This does not install, publish, migrate application state, or copy private keys.
Normal release packaging continues to consume the original Release APK.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import zipfile


JAVA = r'''
import com.android.apksig.*;
import java.io.File;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.HexFormat;
public final class UpgradeLineage {
  static void require(boolean value) {
    if (!value) throw new IllegalStateException("APK signature handoff verification failed");
  }
  static ApkVerifier.Result verify(String path) throws Exception {
    var result = new ApkVerifier.Builder(new File(path))
        .setMinCheckedPlatformVersion(33).setMaxCheckedPlatformVersion(36).build().verify();
    require(result.isVerified() && result.getSignerCertificates().size() == 1);
    return result;
  }
  static String hash(X509Certificate value) throws Exception {
    return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getEncoded()));
  }
  static void check(String path, X509Certificate old, X509Certificate leaf, boolean handoff)
      throws Exception {
    var result = verify(path);
    var lineage = result.getSigningCertificateLineage();
    require(lineage != null && lineage.size() == 2);
    var certificates = lineage.getCertificatesInLineage();
    require(certificates.get(0).equals(old) && certificates.get(1).equals(leaf)
        && result.getSignerCertificates().get(0).equals(leaf));
    var capabilities = lineage.getSignerCapabilities(old);
    require(capabilities.hasInstalledData() == handoff && capabilities.hasPermission() == handoff
        && !capabilities.hasSharedUid() && !capabilities.hasRollback() && !capabilities.hasAuth());
  }
  public static void main(String[] args) throws Exception {
    if (args.length == 4 && args[0].equals("inputs")) {
      var old = verify(args[1]).getSignerCertificates().get(0);
      var leaf = verify(args[2]).getSignerCertificates().get(0);
      var lineage = SigningCertificateLineage.readFromFile(new File(args[3]));
      require(lineage.size() == 2 && !old.equals(leaf));
      var certificates = lineage.getCertificatesInLineage();
      require(certificates.get(0).equals(old) && certificates.get(1).equals(leaf));
      return;
    }
    if (args.length == 3 && args[0].equals("terminal")) {
      var lineage = SigningCertificateLineage.readFromFile(new File(args[1]));
      require(lineage.size() == 2);
      lineage.updateSignerCapabilities(lineage.getCertificatesInLineage().get(0),
          new SigningCertificateLineage.SignerCapabilities.Builder().setInstalledData(false)
              .setPermission(false).setSharedUid(false).setRollback(false).setAuth(false).build());
      lineage.writeToFile(new File(args[2]));
      return;
    }
    require(args.length == 5 && args[0].equals("verify"));
    var old = verify(args[1]).getSignerCertificates().get(0);
    var leaf = verify(args[2]).getSignerCertificates().get(0);
    require(!old.equals(leaf));
    check(args[3], old, leaf, true);
    check(args[4], old, leaf, false);
    System.out.println("{\"old_certificate_sha256\":\"" + hash(old)
        + "\",\"release_certificate_sha256\":\"" + hash(leaf)
        + "\",\"checked_API_min\":33,\"checked_API_max\":36}");
  }
}
'''


def sha(path):
    result = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def protected(path, contents=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("signing inputs require an owner-only regular file")
        if contents:
            if info.st_size > 16 * 1024:
                raise ValueError("signing input file exceeds its bound")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                return stream.read()
    finally:
        os.close(fd)


def signing_inputs(path):
    allowed = {
        "LOOM_ANDROID_RELEASE_STORE_FILE",
        "LOOM_ANDROID_RELEASE_STORE_PASSWORD",
        "LOOM_ANDROID_RELEASE_KEY_ALIAS",
        "LOOM_ANDROID_RELEASE_KEY_PASSWORD",
    }
    values = {}
    for line in protected(path, contents=True).decode().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:]
        key, separator, value = line.partition("=")
        if not separator or key not in allowed or key in values:
            raise ValueError("unexpected or duplicate signing input")
        words = shlex.split(value)
        if len(words) != 1 or not words[0] or "\n" in words[0] or "\r" in words[0]:
            raise ValueError("one nonempty signing value required")
        values[key] = words[0]
    if values.keys() != allowed:
        raise ValueError("incomplete release signing input")
    store = Path(values["LOOM_ANDROID_RELEASE_STORE_FILE"])
    if not store.is_absolute():
        raise ValueError("absolute release keystore reference required")
    protected(store)
    return values


def payload(path):
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if len(set(names)) != len(names):
            raise ValueError("duplicate APK entries rejected")
        result = {}
        for name in sorted(names):
            signature = re.fullmatch(r"META-INF/(?:[^/]+\.(?:RSA|DSA|EC|SF)|MANIFEST\.MF)", name)
            if not signature:
                result[name] = hashlib.sha256(archive.read(name)).hexdigest()
        return result


def main():
    repo = Path(__file__).resolve().parents[3]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--debug-apk", type=Path, required=True)
    parser.add_argument("--release-apk", type=Path, required=True)
    parser.add_argument("--debug-keystore", type=Path, required=True)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--signing-env", type=Path, default=repo / "deploy/android/android-signing.env")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    values = signing_inputs(args.signing_env)
    protected(args.debug_keystore)
    sources = {str(path): sha(path) for path in [args.debug_apk, args.release_apk]}
    sdk = args.sdk / "build-tools/35.0.1"
    if not (sdk / "apksigner").is_file() or not (sdk / "aapt2").is_file():
        raise ValueError("pinned SDK build-tools required")
    args.output.mkdir(mode=0o700)
    ledger = []
    sensitive = [values[key].encode() for key in [
        "LOOM_ANDROID_RELEASE_STORE_PASSWORD", "LOOM_ANDROID_RELEASE_KEY_PASSWORD"
    ]]

    def run(label, command, passwords=None):
        process = subprocess.run([str(x) for x in command], input=passwords,
                                 capture_output=True, timeout=120)
        for suffix, raw in [("stdout", process.stdout), ("stderr", process.stderr)]:
            for value in sensitive:
                raw = raw.replace(value, b"<redacted>")
            (args.output / (label + "." + suffix)).write_bytes(raw)
        ledger.append({"operation": label, "exit_code": process.returncode,
                       "password_transport": "stdin only"})
        (args.output / "commands.json").write_text(json.dumps(ledger, indent=2) + "\n")
        if process.returncode:
            raise ValueError("SDK operation failed; protected diagnostic retained: " + label)
        return process.stdout

    identities = []
    for label, apk in [("debug", args.debug_apk), ("release", args.release_apk)]:
        run(label + "-original-verify", [sdk / "apksigner", "verify", "--verbose", "--print-certs", apk])
        badging = run(label + "-original-identity", [sdk / "aapt2", "dump", "badging", apk]).decode()
        match = re.search(r"^package: name='([^']+)' versionCode='([0-9]+)'", badging, re.M)
        if not match or match[1] != "io.github.scisaga.loom":
            raise ValueError("existing product package identity required")
        identities.append(match.groups())
    if int(identities[1][1]) < int(identities[0][1]):
        raise ValueError("Release application version must not precede the original Debug version")

    old = ["--ks", args.debug_keystore, "--ks-key-alias", "androiddebugkey",
           "--ks-pass", "stdin", "--key-pass", "stdin"]
    new = ["--ks", values["LOOM_ANDROID_RELEASE_STORE_FILE"], "--ks-key-alias",
           values["LOOM_ANDROID_RELEASE_KEY_ALIAS"], "--ks-pass", "stdin", "--key-pass", "stdin"]
    # Android SDK debug keystores use these conventional, non-release credentials.
    passwords = ("android\nandroid\n" + values["LOOM_ANDROID_RELEASE_STORE_PASSWORD"] + "\n"
                 + values["LOOM_ANDROID_RELEASE_KEY_PASSWORD"] + "\n").encode()
    compatibility = args.output / "compatibility.lineage"
    terminal = args.output / "terminal.lineage"
    run("create-compatibility-proof", [sdk / "apksigner", "rotate", "--out", compatibility,
        "--old-signer", *old, "--set-installed-data", "true", "--set-permission", "true",
        "--set-shared-uid", "false", "--set-rollback", "false", "--set-auth", "false",
        "--new-signer", *new], passwords)
    java = args.output / "UpgradeLineage.java"
    java.write_text(JAVA)
    classpath = os.pathsep.join([str(args.output), str(sdk / "lib/apksigner.jar")])
    run("compile-independent-lineage-reader", ["javac", "-cp", classpath, java])
    run("verify-original-APK-signers-before-payload-signing", ["java", "-cp", classpath,
        "UpgradeLineage", "inputs", args.debug_apk, args.release_apk, compatibility])
    run("remove-temporary-old-capabilities", ["java", "-cp", classpath, "UpgradeLineage",
                                            "terminal", compatibility, terminal])
    original_payload = payload(args.release_apk)
    artifacts = []
    for phase, lineage in [("compatibility", compatibility), ("terminal", terminal)]:
        apk = args.output / ("loom-private-" + phase + "-transition.apk")
        run(phase + "-sign", [sdk / "apksigner", "sign", *old, "--next-signer", *new,
            "--lineage", lineage, "--rotation-min-sdk-version", "33", "--out", apk,
            args.release_apk], passwords)
        run(phase + "-verify", [sdk / "apksigner", "verify", "--verbose", "--print-certs", apk])
        if payload(apk) != original_payload:
            raise ValueError("signature handoff changed application payload")
        artifacts.append({"phase": phase, "file": apk.name, "sha256": sha(apk),
                          "payload_equals_original_release": True})
    audit = json.loads(run("independent-certificate-and-capability-audit", ["java", "-cp",
        classpath, "UpgradeLineage", "verify", args.debug_apk, args.release_apk,
        args.output / artifacts[0]["file"], args.output / artifacts[1]["file"]]))
    for path, digest in sources.items():
        if sha(path) != digest:
            raise ValueError("original APK changed during preparation")
    manifest = {
        "private_one_time_platform_signature_handoff": True,
        "public_release_APK_unchanged": True,
        "package": identities[1][0], "version_code": identities[1][1],
        "original_debug_version_code": identities[0][1],
        "input_APK_sha256": sources, "script_sha256": sha(__file__),
        "apksigner_jar_sha256": sha(sdk / "lib/apksigner.jar"),
        "signature_audit": audit, "artifacts": artifacts,
        "install_order_API33_plus": [artifacts[0]["file"], artifacts[1]["file"],
                                     str(args.release_apk)],
        "temporary_installed_data_and_signature_permission_handoff": True,
        "terminal_old_capabilities_all_false": True,
        "old_shared_UID_rollback_and_auth_never_granted": True,
        "old_instrumentation_access_not_proven_revoked_by_capability_flags": True,
        "API32_or_lower_not_supported_by_this_procedure": True,
        "no_ADB_install_publish_data_reset_identity_or_protocol_change": True,
        "actual_UID_Keystore_all_profile_progress_and_business_acceptance_required": True,
    }
    (args.output / "signature-handoff.json").write_text(json.dumps(manifest, indent=2) + "\n")
    values.clear()
    print("Prepared private signature handoff; original Release APK and native payloads unchanged")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        print("Signature handoff preparation failed: " + type(error).__name__, file=sys.stderr)
        sys.exit(1)
