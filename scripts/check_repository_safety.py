#!/usr/bin/env python3
"""Reject credentials and deployment metadata from tracked repository files.

This check deliberately reports only the category and location of a match. It
never prints a suspected secret or endpoint value into CI logs.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]

SECRET_PATTERNS = {
    "private key": re.compile(
        rb"-----BEGIN " rb"(?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
    ),
    "AWS access key": re.compile(rb"AKIA[0-9A-Z]{16}"),
    "GitHub token": re.compile(rb"gh[pousr]_[A-Za-z0-9]{30,}"),
    "Slack token": re.compile(rb"xox[baprs]-[A-Za-z0-9-]{10,}"),
    "Enrollment invitation": re.compile(
        rb"loom://enroll" rb"#[A-Za-z0-9_-]{20,}"
    ),
    "credentialed URL": re.compile(rb"https?://[^/@\s]+:[^/@\s]+@"),
}

IPV4 = re.compile(r"(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])")
DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
APPROVED_PUBLIC_IPS = {
    "1.1.1.1",       # Cloudflare DNS, used as an explicit resolver example.
    "8.8.4.4",       # Google DNS, used by resolver tests.
    "8.8.8.8",       # Google DNS, used by resolver tests and design notes.
    "9.9.9.9",       # Quad9 DNS, used by resolver tests.
    "119.29.29.29",  # DNSPod resolver explicitly selected by example SSOT.
    "140.82.112.0",  # Published GitHub service range used in a UI example.
    "192.88.99.0",   # IANA deprecated 6to4 prefix base; geography rejects this range.
    "223.5.5.5",     # AliDNS public resolver in the reviewed invitation preset.
    "223.6.6.6",     # AliDNS encrypted alternate in the same preset.
}

DOMAIN = re.compile(
    r"(?<![A-Za-z0-9.-])(?:[A-Za-z0-9-]+\.)+"
    r"(?:cc|cn|com|dev|io|net|org)(?![A-Za-z0-9-])",
    re.IGNORECASE,
)
GO_SELECTOR = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*){2,}\b")
APPROVED_DOMAIN_BASES = {
    "aliyun.com",
    "android.com",  # Official Android XML schema namespace.
    "anthropic.com",
    "apache.org",  # Apache-2.0 license text and upstream licensing reference.
    "baidu.com",
    "cloudflare.com",
    "docker.com",
    "d3js.org",  # Pinned D3 distribution copyright and source reference.
    "github.com",
    "githubusercontent.com",  # Hash-pinned upstream Natural Earth and D3 source assets.
    "go.etcd.io",  # Pinned bbolt module used for the original report collection.
    "golang.org",
    "google.com",
    "gradle.org",  # Official Gradle wrapper distribution host.
    "gstatic.com",
    "gnu.org",  # GPL license text and canonical license reference.
    "ipify.org",
    "ipwhois.io",  # Documentation for the approved public-ingress location estimates.
    "jsdelivr.net",  # Pinned same-origin D3 asset's upstream distribution.
    "lukechampine.com",  # Upstream Go module path in the reviewed data-plane source patch.
    "microsoft.com",  # Windows manifest schema namespaces.
    "naturalearthdata.com",  # Public-domain land geometry source and license.
    "oaistatic.com",
    "openai.com",
    "pkg.go.dev",  # Official Go package API documentation.
    "qq.com",  # Independent regional HTTPS endpoint used by Android TUN health checks.
    "rfc-editor.org",  # Canonical RFC text used by the native IP transport model.
    "sagernet.org",
    "signpath.io",  # Official release signing service.
    "signpath.org",  # Open-source signing foundation.
    "software.sslmate.com",  # Pinned PKCS#12 encoder module and API reference.
    "w3.org",
    "wireguard.com",
    "wintun.net",  # Official Wintun component download and license.
    "wixtoolset.org",  # WiX installer XML schema namespace.
    "zlib.com",
    "zx2c4.com",  # Upstream WireGuard source repository.
}
EXAMPLE_DOMAIN_SUFFIXES = (
    ".example",
    ".example.com",
    ".example.net",
    ".example.org",
)

SITE_LIKE_ID = re.compile(
    r"(?<![A-Za-z0-9-])[a-z]{2}[0-9]{2}(?![A-Za-z0-9-])", re.IGNORECASE
)
APPROVED_SITE_EXAMPLES = {"gw01", "sh01"}
IPV6_NETWORK_LITERAL = re.compile(
    r"(?<![\w:./%\[\]@-])[0-9A-Fa-f:]+/[0-9]{1,3}(?![\w:./%\[\]@-])"
)


def tracked_files() -> list[Path]:
    result = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
    )
    paths = [ROOT / value.decode() for value in result.stdout.split(b"\0") if value]
    # Include this new checker before its first commit as well as after it is tracked.
    checker = Path(__file__).resolve()
    if checker not in paths:
        paths.append(checker)
    return paths


def approved_domain(value: str) -> bool:
    value = value.lower().lstrip(".")
    if value in {"example.com", "example.net", "example.org"}:
        return True
    if value.endswith(EXAMPLE_DOMAIN_SUFFIXES):
        return True
    return any(value == base or value.endswith("." + base) for base in APPROVED_DOMAIN_BASES)


def approved_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        # Invalid addresses belong to validation tests and cannot identify a host.
        return True
    if any(address in network for network in DOCUMENTATION_NETWORKS):
        return True
    if not address.is_global:
        return True
    return value in APPROVED_PUBLIC_IPS


def broad_ipv6_network_spans(line: str) -> list[tuple[int, int]]:
    """Recognize standard/broad network literals, never host/URL fragments or IDs."""
    spans = []
    for match in IPV6_NETWORK_LITERAL.finditer(line):
        try:
            interface = ipaddress.IPv6Interface(match.group(0))
        except ValueError:
            continue
        # §12：只允许前 16 位非零且前缀不超过 16 位的宽网段；容纳边界测试的
        # 更宽掩码，但不豁免部署子网或含具体主机位的地址。
        if interface.network.prefixlen <= 16 and interface.ip.packed[2:] == bytes(14):
            spans.append(match.span())
    return spans


def line_number(data: bytes, offset: int) -> int:
    return data.count(b"\n", 0, offset) + 1


def go_code_line(line: str, state: str) -> tuple[str, str]:
    """Mask Go literals/comments without changing selector offsets."""
    result = list(line)
    index = 0
    while index < len(line):
        if state:
            result[index] = " "
            if state == "/*" and line.startswith("*/", index):
                result[index:index + 2] = "  "
                index += 2
                state = ""
                continue
            if state in {'"', "'"} and line[index] == "\\":
                result[index:index + 2] = " " * len(line[index:index + 2])
                index += 2
                continue
            if state != "/*" and line[index] == state:
                state = ""
        elif line.startswith("//", index):
            result[index:] = " " * (len(line) - index)
            break
        elif line.startswith("/*", index):
            result[index:index + 2] = "  "
            index += 2
            state = "/*"
            continue
        elif line[index] in {'"', "'", "`"}:
            state = line[index]
            result[index] = " "
        index += 1
    return "".join(result), state


def go_code_lines(text: str, patch: bool) -> dict[int, str]:
    """Read code only; patch old/new sides have independent literal state."""
    result = {}
    old_state = new_state = ""
    old_go = target_go = False
    old_left = new_left = 0
    for number, line in enumerate(text.splitlines(), 1):
        if not patch:
            result[number], new_state = go_code_line(line, new_state)
            continue
        if old_left or new_left:
            prefix, source = line[:1], line[1:]
            if prefix not in {" ", "+", "-"}:
                continue
            old_code = new_code = ""
            if prefix in {" ", "-"}:
                old_code, old_state = go_code_line(source, old_state)
                old_left -= 1
            if prefix in {" ", "+"}:
                new_code, new_state = go_code_line(source, new_state)
                new_left -= 1
            if target_go:
                code = old_code if prefix == "-" else new_code
                if prefix == " ":
                    code = "".join(a if a == b else " " for a, b in zip(old_code, new_code))
                result[number] = " " + code
        elif line.startswith("--- "):
            old_go = line[4:].split("\t", 1)[0].endswith(".go")
            target_go = False
        elif line.startswith("+++ "):
            target = line[4:].split("\t", 1)[0]
            target_go = target.endswith(".go") or target == "/dev/null" and old_go
        else:
            hunk = re.match(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@", line)
            if hunk:
                old_left = int(hunk[1] or "1")
                new_left = int(hunk[2] or "1")
                old_state = new_state = ""
    return result


def main() -> int:
    failures: list[tuple[str, int, str]] = []
    for path in tracked_files():
        if not path.is_file() or path.stat().st_size > 5_000_000:
            continue
        data = path.read_bytes()
        if b"\0" in data:
            continue
        relative = path.relative_to(ROOT).as_posix()

        for category, pattern in SECRET_PATTERNS.items():
            for match in pattern.finditer(data):
                failures.append((relative, line_number(data, match.start()), category))

        text = data.decode("utf-8", errors="ignore")
        dependency_metadata = relative in {"go.mod", "go.sum"}
        go_lines = go_code_lines(text, path.suffix == ".patch") if path.suffix in {".go", ".patch"} else {}
        for line_no, line in enumerate(text.splitlines(), 1):
            # Manifest assembly versions have four parts but are not endpoints.
            ip_line = line
            if path.suffix == ".manifest":
                ip_line = re.sub(r'\bversion="[0-9]+(?:\.[0-9]+){3}"', "", line)
            for match in IPV4.finditer(ip_line):
                if not approved_ip(match.group(0)):
                    failures.append((relative, line_no, "unapproved public IPv4 address"))
            # Java/Kotlin package and import names commonly end in `.io` or
            # `.net`; they are identifiers, not deployment endpoints. String
            # literals cannot be part of these declarations, so skipping the
            # whole declaration does not weaken the endpoint boundary.
            domain_line = line
            if dependency_metadata:
                domain_line = ""
            if re.match(r"^\s*(?:package|import)\s+[A-Za-z0-9_.*]+\s*;?\s*$", line):
                domain_line = ""
            for match in DOMAIN.finditer(domain_line):
                value = match.group(0)
                code = go_lines.get(line_no, "")
                if any(selector.start() <= match.start() and match.end() <= selector.end()
                       for selector in GO_SELECTOR.finditer(code)):
                    continue
                followed_by_member = (
                    match.end() + 1 < len(domain_line)
                    and domain_line[match.end()] == "."
                    and domain_line[match.end() + 1].isupper()
                )
                inside_double_quotes = domain_line[:match.start()].count('"') % 2 == 1
                source_identifier = path.suffix in {".cs", ".go", ".java", ".kt", ".py"} and not inside_double_quotes
                if path.suffix == ".go":
                    source_identifier = code[match.start():match.end()] == value
                android_component = "android:name=" in domain_line and followed_by_member
                if (source_identifier and any(character.isupper() for character in value)) or \
                        (followed_by_member and (source_identifier or android_component)):
                    continue
                if not approved_domain(value):
                    failures.append((relative, line_no, "unapproved public domain"))
            network_spans = broad_ipv6_network_spans(line)
            if dependency_metadata:
                continue
            for match in SITE_LIKE_ID.finditer(line):
                in_network = any(start <= match.start() and match.end() <= end
                                 for start, end in network_spans)
                # netip's exact address conversion is code, not a node name.
                # Keep the exception to this call syntax outside literals and comments.
                source_call = (path.suffix in {".go", ".patch"}
                               and match.group(0) == "As" + "16"
                               and line[max(0, match.start() - 1):match.start()] == "."
                               and line[match.end():match.end() + 2] == "()"
                               and line[:match.start()].count('"') % 2 == 0
                               and line[:match.start()].count("`") % 2 == 0
                               and "//" not in line[:match.start()])
                if match.group(0).lower() not in APPROVED_SITE_EXAMPLES and not in_network and not source_call:
                    failures.append((relative, line_no, "site-like device identifier"))

    if not failures:
        print("repository safety check passed")
        return 0

    print("repository safety check failed:", file=sys.stderr)
    for path, line, category in sorted(set(failures)):
        print(f"  {path}:{line}: {category}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
