#!/usr/bin/env python3
"""Generate editable target-state Web prototypes from the current UI projection.

All examples are synthetic. The SVGs are design references, not a deployment
readback or a source of control authority. The generator never reads an output
SVG, a screenshot, a clock, a network service, or production configuration.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from functools import cache
import json
import math
from pathlib import Path
import re
from xml.sax.saxutils import escape
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
OUTPUT = ASSETS / "control-center"
SVG_NS = "http://www.w3.org/2000/svg"
PAGE_SHIFT = 24
PAGE_BG = "#FCFCFB"
PANEL_BORDER = "#E2E6E3"
ACTION_GREEN = "#248F66"
ROUTE_BLUE = "#466FC2"
SELECTED_BG = "#EDF3FC"

# Fixture identities stay synthetic. UI labels use the concise names requested
# for the drawings; provenance and fixture semantics belong in the review doc.
DISPLAY_NAMES = {
    "demo-control-a": "control-a", "demo-control-b": "control-b",
    "demo-forward-b": "relay-east", "demo-forward-c": "relay-west",
    "demo-egress-e": "internet-exit", "demo-phone-f": "android-phone",
    "demo-laptop": "workstation", "demo-access-g": "access-g", "demo-network": "Loom network",
    "demo-new-phone": "new-phone", "demo-new-relay": "new-relay", "demo-relay-g": "relay-g",
    "demo-control-c": "control-c", "demo-invite-qr": "join-access-g",
    "demo-invite-ssh": "join-workstation", "demo-invite-script": "join-relay-g",
    "demo-invite-control": "join-control-c",
    "demo-video": "media", "demo-work": "work-apps", "demo-private": "private-app",
    "demo-default": "All internet",
    "demo-private-access": "private-access",
    "demo-direct-policy": "direct-access", "demo-office": "office-network",
    "demo-work-access": "work-access", "demo-work-phone": "work-phone",
    "demo-work-phone-invite": "join-work-phone",
    "demo-policy": "media-access", "demo-lan-policy": "office-lan",
    "demo-printer.loom": "printer.loom", "demo-request-001": "request-001",
    "demo-link-wg": "link-wg", "demo-link-hy2": "link-hy2",
    "demo-link-a-b": "link-a-east", "demo-link-a-c": "link-a-west",
    "demo-link-a-cb": "link-a-b", "demo-link-b-cb": "link-east-b",
    "demo-link-c-cb": "link-west-b", "demo-link-e-b": "link-exit-east",
    "demo-link-e-cb": "link-exit-b", "demo-wg-forward-c": "wg-relay-west",
    "demo-linux-agent": "loom-agent", "demo-linux-cli": "loom-cli",
    "demo-linux-ui": "loom-web", "demo-android-app": "loom-android",
    "demo-android-apk": "loom.apk", "demo-android-symbols": "android-symbols",
    "demo-windows-app": "loom-windows", "demo-windows-installer": "loom-installer",
    "demo-windows-portable": "loom-portable", "demo-agent": "loom-agent",
    "demo-1.2.0": "1.2.0", "demo-42": "42",
}

# Pure drawing fixtures: a node selects policies; each policy owns one service.
SERVICE_FIXTURES = {
    "demo-video": {"kind": "internet", "target": "+.cdn.media.example, api.media.example:443"},
    "demo-office": {"kind": "local_network", "target": "198.51.100.0/24 · gateway demo-forward-c"},
    "demo-private": {"kind": "internet", "target": "private.example:443"},
}
POLICY_FIXTURES = {
    "demo-policy": {"service": "demo-video", "summary": "Fixed exit: internet-exit. Any eligible entry or relay."},
    "demo-direct-policy": {"service": "demo-video", "summary": "Direct only · no routes through Loom"},
    "demo-lan-policy": {"service": "demo-office", "summary": "Via the fixed LAN gateway · entry and transit unrestricted"},
}

# Fixed join scenarios shared by draft, delivery and device-detail drawings.
# These are drawing inputs, not an enrollment store or runtime state machine.
JOIN_SCENES = {
    "qr": {"name": "demo-new-phone", "device": "demo-access-g", "invite": "demo-invite-qr",
           "roles": ("access",), "policies": ("demo-direct-policy",)},
    "ssh": {"name": "demo-laptop", "device": "demo-laptop", "invite": "demo-invite-ssh",
            "roles": ("access", "forward"), "policies": ("demo-policy", "demo-lan-policy")},
    "script": {"name": "demo-new-relay", "device": "demo-relay-g", "invite": "demo-invite-script",
               "roles": ("forward", "internet_egress"), "policies": ()},
    "control": {"name": "demo-control-c", "device": "demo-control-c", "invite": "demo-invite-control",
                "roles": ("forward", "control"), "policies": ()},
}
ACCESS_EDIT_DEVICE = "demo-forward-c"
ACCESS_GRANT_CHANGE = ("demo-policy", "demo-direct-policy")
SSH_TARGET = ("192.0.2.10", "22", "root")
INVITATION_EXPIRY = "Expires 2030-01-02 00:00 UTC"
JOIN_FILES = {
    "qr": "02-nodes-add-qr-delivery.svg",
    "script": "02-nodes-add-script-delivery.svg",
    "ssh": "02-nodes-add-ssh-result.svg",
}

# Fixed, counter-derived chart fixtures. None is an unobserved hour, never zero.
# A link's two series count TX at each endpoint; peer RX is not added again.
TRAFFIC_ACTIVITY = (3, 2, 3, 4, None, 5, 7, 11, 10, 8, 7, 8,
                    10, 12, 15, 13, 16, None, 12, 9, 8, 7, 6, 4)
TRAFFIC_LINKS = (
    ("demo-link-wg", "demo-control-a", "demo-egress-e", 768, 512),
    ("demo-link-a-b", "demo-control-a", "demo-forward-b", 384, 128),
    ("demo-link-a-c", "demo-control-a", "demo-forward-c", 256, 192),
    ("demo-link-a-cb", "demo-control-a", "demo-control-b", 64, 32),
    ("demo-link-e-b", "demo-egress-e", "demo-forward-b", 320, 192),
    ("demo-link-e-cb", "demo-egress-e", "demo-control-b", 96, 64),
    ("demo-link-b-cb", "demo-forward-b", "demo-control-b", 128, 64),
    # demo-link-c-cb changed spec: old-scope counters cannot fill its new series.
)

# Each position is the last valid runtime sample in that hour, not uptime.
# Runtime, interface counters and business probes remain independent inputs.
RUNTIME_HISTORY = {
    "demo-control-a": ("running",) * 4 + (None,) + ("running",) * 12 + (None,) + ("running",) * 6,
    "demo-control-b": ("running",) * 18 + (None,) * 6,
    "demo-forward-b": ("running",) * 12 + ("failed",) * 2 + ("running",) * 6 + (None,) * 4,
    "demo-forward-c": ("running",) * 9 + (None,) + ("running",) * 14,
    "demo-egress-e": ("running",) * 7 + ("failed",) + ("running",) * 16,
    "demo-phone-f": (None,) * 24,
}

# Link observations have their own direction, transport and current spec scope.
# Historical failures and gaps do not infer either endpoint's runtime state.
LINK_HISTORY = {
    "demo-link-wg": ("available",) * 4 + (None,) + ("available",) * 12 + (None,) + ("available",) * 6,
    "demo-link-wg-reverse": ("available",) * 9 + (None,) + ("available",) * 14,
    "demo-link-hy2": (None,) * 24,
    "demo-link-a-b": ("available",) * 9 + ("unavailable",) * 2 + ("available",) * 13,
    "demo-link-a-c": ("available",) * 24,
    "demo-link-a-cb": ("available",) * 18 + (None,) * 6,
    "demo-link-e-b": ("available",) * 14 + (None,) + ("available",) * 9,
    "demo-link-e-cb": ("available",) * 16 + ("unavailable",) * 2 + (None,) * 6,
    "demo-link-b-cb": (None,) * 23 + ("available",),
    "demo-link-c-cb": (None,) * 24,
}

# Synthetic current-scope, directed transport measurements. RTT values are
# retained successful minute summaries in a 15-minute window; None/absence is
# never a zero. TX entries are (bytes, observed seconds) within the last 5m.
# Unknown, expired and old-spec LinkIDs deliberately have no current metrics.
LINK_MEASUREMENTS = {
    "demo-link-wg": {
        "source": "demo-control-a", "target": "demo-egress-e", "age": "18s ago",
        "rtt_ms": (34, 35, 36, 37, 38, 39, 38, 36, 37, 46, 42, 35, 38, 37),
        "tx_deltas": ((240_000_000, 150), (240_000_000, 150)),
    },
    "demo-link-a-b": {
        "source": "demo-control-a", "target": "demo-forward-b", "age": "24s ago",
        "rtt_ms": (18, 19, 20, 22, 21, 24, 20, 20, 18, 19, 22, 21, 20, 22, 21),
        "tx_deltas": ((157_500_000, 150), (157_500_000, 150)),
    },
    "demo-link-a-c": {
        "source": "demo-control-a", "target": "demo-forward-c", "age": "31s ago",
        "rtt_ms": (20, 21, 22, 22, 24, 22, 23, 26, 21, 22, 23, 25, 22),
        "tx_deltas": ((0, 150), (0, 150)),
    },
    "demo-link-e-b": {
        "source": "demo-egress-e", "target": "demo-forward-b", "age": "42s ago",
        "rtt_ms": (28, 29, 30, 31, 32, 38, 35, 30, 29, 33, 31, 32),
        "tx_deltas": ((180_000_000, 150), (180_000_000, 150)),
    },
    "demo-link-b-cb": {
        "source": "demo-control-b", "target": "demo-forward-b", "age": "12s ago",
        "rtt_ms": (15,), "tx_deltas": (),
    },
}

# One device / Service / candidate scope. Successful HTTPS request duration is
# independent of transport RTT, interface counters and device runtime reports.
PATH_CONTEXT = {
    "device": "demo-phone-f", "service": "demo-video", "policy": "demo-policy",
    "candidate": "demo-media-relay-wg", "policy_id": "demo-policy", "selection_age": "8s ago",
    "target": "media.example", "probe": "media.example/health", "business_age": "8s ago",
    "first_hop_ms": 12, "first_hop_age": "11s ago",
}
PATH_BUSINESS_SAMPLES = (
    ("available", 164), ("available", 152), ("available", 142), ("unknown", None),
    ("available", 141), ("available", 138), ("available", 134), ("unavailable", None),
    ("unavailable", None), ("available", 173), ("available", 149), ("available", 144),
    ("available", 137), ("available", 132), ("available", 129), ("available", 131),
    ("unknown", None), ("available", 140), ("available", 136), ("available", 128),
    ("available", 130), ("available", 124), ("available", 128), ("available", 126),
)

# A later, synthetic multi-device snapshot for the Live paths summary only.
# These inputs describe assignments and reported selections, not every candidate.
PATH_GROUPS = {
    "wg": {"label": "control-a → internet-exit", "caption": "WG relay · shared entry and link-wg",
           "key": ("demo-wg-entry-a", "WG", ("demo-control-a", "demo-egress-e"),
                   (("demo-link-wg", "demo-current-link-spec"),), "demo-egress-e")},
    "direct": {"label": "Direct", "caption": "No managed nodes", "key": ("direct",)},
    "unconfirmed": {"label": "No confirmed route", "caption": "Missing or unmatched device selection", "key": None},
}
PATH_SUMMARY_SERVICES = (
    ("media", "demo-video", "Internet · 2 domain rules"),
    ("office", "demo-office", "LAN · fixed gateway relay-west"),
    ("private", "demo-private", "Internet · private.example"),
    ("work", "demo-work", "Suspended · conflicting service changes"),
)
PATH_ASSIGNMENTS = (
    {"scene": "current", "device": "demo-phone-f", "name": "demo-phone-f", "service": "demo-video", "policy": "demo-policy",
     "group": "wg", "selection": "fresh", "target": "available", "reason": "HTTPS 200 · media.example/health", "age": "8s ago"},
    {"scene": "failed", "device": "demo-laptop", "name": "demo-laptop", "service": "demo-video", "policy": "demo-policy",
     "group": "wg", "selection": "fresh", "target": "unavailable", "reason": "HTTPS 503 · media.example/health", "age": "10s ago"},
    {"scene": "direct", "device": "demo-access-g", "name": "demo-new-phone", "service": "demo-video", "policy": "demo-direct-policy",
     "group": "direct", "selection": "fresh", "target": "unknown", "reason": "No target result · media.example/health", "age": "Selection · 15s ago"},
    {"scene": "pending", "device": "demo-forward-c", "name": "demo-forward-c", "service": "demo-video", "policy": "demo-direct-policy",
     "group": "unconfirmed", "selection": "pending", "target": "unknown", "reason": "Policy changed · waiting for this device", "age": "No matching report"},
    {"scene": "lan", "device": "demo-laptop", "name": "demo-laptop", "service": "demo-office", "policy": "demo-lan-policy",
     "group": "unconfirmed", "selection": "missing", "target": "unknown", "reason": "No selection or target result · 198.51.100.42", "age": "No report received"},
)


def path_members(service: str, group: str = "all") -> tuple[dict, ...]:
    """Filter drawing records; no synthesized device × service combinations."""
    members = [r for r in PATH_ASSIGNMENTS if r["service"] == service]
    if group == "failed":
        members = [r for r in members if r["target"] == "unavailable"]
    elif group == "unknown":
        members = [r for r in members if r["target"] == "unknown"]
    elif group in PATH_GROUPS:
        route_key = PATH_GROUPS[group]["key"]
        members = [r for r in members if (PATH_GROUPS[r["group"]]["key"] if r["selection"] == "fresh" else None) == route_key]
    return tuple(sorted(members, key=lambda r: (r["name"], r["device"])))


def observed_rate_mbps(deltas: tuple[tuple[int, int], ...]) -> float | None:
    if not deltas:
        return None
    if any(value < 0 or not 0 < seconds <= 180 for value, seconds in deltas):
        raise ValueError("rate requires valid adjacent counter deltas")
    duration = sum(seconds for _, seconds in deltas)
    if duration > 300:
        raise ValueError("rate coverage exceeds the five-minute window")
    return sum(value for value, _ in deltas) * 8 / duration / 1_000_000


def rtt_percentiles(values: tuple[int, ...]) -> tuple[int, int] | None:
    if len(values) < 2:
        return None
    ordered = sorted(values)
    return tuple(ordered[math.ceil(len(ordered) * percentile / 100) - 1] for percentile in (50, 95))


def link_stats(link_id: str) -> dict | None:
    measured = LINK_MEASUREMENTS.get(link_id)
    if measured is None:
        return None
    percentiles = rtt_percentiles(measured["rtt_ms"])
    return {
        **measured,
        "latency": measured["rtt_ms"][-1],
        "rate": observed_rate_mbps(measured["tx_deltas"]),
        "coverage": sum(seconds for _, seconds in measured["tx_deltas"]),
        "samples": len(measured["rtt_ms"]),
        "p50": percentiles[0] if percentiles is not None else None,
        "p95": percentiles[1] if percentiles is not None else None,
        "variation": percentiles[1] - percentiles[0] if percentiles is not None else None,
    }


def rate_label(rate: float | None) -> str:
    return "unknown" if rate is None else f"{rate:.1f} Mbps"


def variation_label(variation: int | None) -> str:
    return "unknown" if variation is None else f"Δ {variation} ms"


def traffic_series(*, link_id: str = "", device: str = "", direction: str = "tx") -> tuple[int | None, ...]:
    weight = 0
    for identity, left, right, left_tx, right_tx in TRAFFIC_LINKS:
        if link_id and identity != link_id:
            continue
        if not device:
            weight += left_tx + right_tx
        elif device == left:
            weight += left_tx if direction == "tx" else right_tx
        elif device == right:
            weight += right_tx if direction == "tx" else left_tx
    return tuple(None if value is None or not weight else value * weight * 1024**2 for value in TRAFFIC_ACTIVITY)


def traffic_total(values: tuple[int | None, ...]) -> int | None:
    observed = [value for value in values if value is not None]
    return sum(observed) if observed else None


def byte_size(value: int | None) -> str:
    if value is None:
        return "unknown"
    return f"{value / 1024**3:,.1f} GiB"


def display_text(value: str) -> str:
    for identity in sorted(DISPLAY_NAMES, key=lambda item: (-len(item), item)):
        value = value.replace(identity, DISPLAY_NAMES[identity])
        value = value.replace(identity.upper(), DISPLAY_NAMES[identity].upper())
    return value


def logo_geometry() -> tuple[str, str]:
    source = ASSETS / "loom-logo-v4.svg"
    root = ET.parse(source).getroot()
    group = root.find(f".//{{{SVG_NS}}}g")
    if group is None:
        raise ValueError("approved logo group missing")
    paths = group.findall(f"{{{SVG_NS}}}path")
    if len(paths) < 2:
        raise ValueError("approved logo paths missing")
    return (" ".join(path.attrib["d"].strip() for path in paths), group.attrib["transform"])


STYLE = """
    .ui { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; fill:#181B1A }
    .mono { font-family: "Intel One Mono", "SFMono-Regular", Consolas, monospace }
    .title { font-size:29px; font-weight:700; letter-spacing:-.4px }
    .section { font-size:16px; font-weight:500 }
    .metric { font-size:22px; font-weight:650; letter-spacing:-.3px }
    .body { font-size:14px }
    .small { font-size:12px }
    .tiny { font-size:11px }
    .micro { font-size:10px }
    .eyebrow { font-size:11px; font-weight:600; letter-spacing:.35px }
    .column-label { font-size:12px; font-weight:500 }
    .tab-current { font-weight:600 }
    .numeric { font-variant-numeric:tabular-nums }
    .muted { fill:#6E7771 }
    .faint { fill:#929B95 }
    .green { fill:#218A61 }
    .amber { fill:#A66A14 }
    .red { fill:#B74E4E }
    .blue { fill:#427994 }
    .white { fill:#FFFFFF }
    .nav { font-size:13px }
    .nav-icon { fill:none; stroke:#79837D; stroke-width:1.45; stroke-linecap:round; stroke-linejoin:round }
    .nav-active { fill:none; stroke:#1B201D; stroke-width:1.6; stroke-linecap:round; stroke-linejoin:round }
    .rule { stroke:#E2E6E3; stroke-width:1 }
    .dash { stroke:#ABB7AF; stroke-width:1.5; stroke-dasharray:5 5; fill:none }
    .link { stroke:#B8C4BC; stroke-width:2; fill:none }
    .selected { stroke:#466FC2; stroke-width:2.3; fill:none; marker-end:url(#route-arrow) }
    a:focus-visible { outline:2px solid #466FC2; outline-offset:3px }
"""


NAV = (
    ("Overview", "overview", 242, 104, "icon-grid", "01-overview.svg"),
    ("Nodes", "nodes", 359, 72, "icon-node", "02-nodes.svg"),
    ("Topology", "topology", 445, 101, "icon-topology", "03-topology.svg"),
    ("Live paths", "live-paths", 560, 106, "icon-path", "04-live-paths.svg"),
    ("Access configuration", "services", 680, 181, "icon-service", "05-services.svg"),
    ("Releases", "releases", 875, 95, "icon-release", "07-releases-linux.svg"),
    ("Events", "events", 984, 79, "icon-events", "08-events.svg"),
    ("Administration", "administration", 1077, 140, "icon-signed", "09-administration.svg"),
)

PAGE_STATUS = {
    "nodes": "Six stable device identities · three current runtime reports",
    "topology": "Nine explicit relay LinkIDs · five fresh results · four unknown",
    "services": "Four known Services · device assignments select policies independently",
    "deployments": "Signed catalog verified · one of five targets has a matching readback",
    "events": "Verified local history · current state is read independently",
    "releases-linux": "Linux catalog entries verified · demo-forward-c has a matching applied readback",
    "releases-android": "Android catalog entries verified · application depends on device report",
    "releases-windows": "Windows catalog entries verified · no enrolled Windows target",
    "operations": "Device authorization saved locally · application remains unknown",
}


class Canvas:
    def __init__(self, name: str, title: str, subtitle: str, section: str, active: str, *,
                 height: int = 992, content_x: int = 24, show_status: bool = True,
                 heading_baselines: tuple[int, int, int] = (80, 110, 136), body_offset: int = 0):
        self.name = name
        self.role = "document" if active in {"services", "policies"} else "img"
        self.height = height
        self.body_offset = body_offset
        self.parts: list[str] = []
        self.add(f'<rect width="1586" height="{height}" fill="{PAGE_BG}"/>')
        self.header(active)
        breadcrumb_y, title_y, subtitle_y = heading_baselines
        if content_x != 24:
            self.txt(content_x, breadcrumb_y, section.replace(" / ", " › "), "small muted")
        self.txt(content_x, title_y, title, "title")
        if subtitle:
            self.txt(content_x, subtitle_y, subtitle, "body muted")
        if show_status and name in PAGE_STATUS:
            attention = name == "services"
            self.circle(30, 155, 5, "#FFFFFF", "#C4994D" if attention else "#8A9890")
            self.txt(47, 159, PAGE_STATUS[name], "small muted")
        self.body_start: int | None = len(self.parts)

    def layout_parts(self) -> list[str]:
        if self.body_start is None:
            return self.parts
        return [
            *self.parts[:self.body_start],
            f'<g transform="translate(0 {self.body_offset - PAGE_SHIFT})">',
            *self.parts[self.body_start:],
            '</g>',
        ]

    def add(self, svg: str) -> None:
        self.parts.append(svg)

    def fit_height(self, bottom: int) -> None:
        self.height = ((bottom + self.body_offset + 7) // 8) * 8
        self.parts[0] = f'<rect width="1586" height="{self.height}" fill="{PAGE_BG}"/>'

    def rect(self, x: int, y: int, w: int, h: int, fill: str = "#FFFFFF", stroke: str = PANEL_BORDER, radius: int = 8, *, panel: bool = False) -> None:
        marker = ' data-ui="panel"' if panel else ''
        self.add(f'<rect{marker} x="{x}" y="{y}" width="{w}" height="{h}" rx="{radius}" fill="{fill}" stroke="{stroke}"/>')

    def line(self, x1: int, y1: int, x2: int, y2: int, cls: str = "rule", *, kind: str = "") -> None:
        marker = f' data-ui="{kind}"' if kind else ''
        self.add(f'<line{marker} class="{cls}" x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}"/>')

    def txt(self, x: int, y: int, value: str, cls: str = "body", anchor: str = "start", *, literal: bool = False) -> None:
        label = str(value) if literal else display_text(str(value))
        self.add(f'<text class="ui {cls}" x="{x}" y="{y}" text-anchor="{anchor}">{escape(label)}</text>')

    def circle(self, x: int, y: int, radius: int, fill: str, stroke: str = "none") -> None:
        self.add(f'<circle cx="{x}" cy="{y}" r="{radius}" fill="{fill}" stroke="{stroke}"/>')

    def icon(self, name: str, x: int, y: int, size: int = 16, cls: str = "nav-icon") -> None:
        self.add(f'<use href="#{name}" x="{x}" y="{y}" width="{size}" height="{size}" class="{cls}"/>')

    def pill(self, x: int, y: int, w: int, label: str, tone: str = "neutral", h: int = 28) -> None:
        colors = {
            "green": ("#ECF7F0", "#C8E5D1", "green"),
            "amber": ("#FFF8EA", "#EFDDBA", "amber"),
            "red": ("#FDF1F0", "#EBCACA", "red"),
            "blue": ("#EEF5F8", "#D4E2EA", "blue"),
            "neutral": ("#F4F6F4", "#DEE4DF", "muted"),
        }
        fill, stroke, text_class = colors[tone]
        self.add('<g data-ui="pill">')
        self.rect(x, y, w, h, fill, stroke, 14)
        self.txt(x + w // 2, y + h // 2 + 4, label, f"small {text_class}", "middle")
        self.add('</g>')

    def button(self, x: int, y: int, w: int, label: str, primary: bool = False, *, height: int = 38) -> None:
        self.add('<g data-ui="button">')
        self.rect(x, y, w, height, ACTION_GREEN if primary else "#FFFFFF", ACTION_GREEN if primary else "#CCD2CE", 6)
        self.txt(x + w // 2, y + height // 2 + 4, label, "small white" if primary else "small", "middle")
        self.add('</g>')

    def card(self, x: int, y: int, w: int, h: int, title: str, note: str = "") -> None:
        self.rect(x, y, w, h, panel=True)
        self.txt(x + 20, y + 32, title, "section")
        if note:
            self.txt(x + w - 18, y + 31, note, "small muted", "end")
        self.line(x, y + 48, x + w, y + 48, kind="panel-header")

    def rows(self, x: int, y: int, widths: tuple[int, ...], headings: tuple[str, ...], rows: list[tuple[str, ...]], row_h: int = 55, color_last: bool = False, *, edges: tuple[int, int] | None = None) -> None:
        xpos = [x]
        for width in widths[:-1]:
            xpos.append(xpos[-1] + width)
        for xx, heading in zip(xpos, headings):
            self.txt(xx, y, heading, "column-label muted")
        left, right = edges or (x, x + sum(widths))
        self.line(left, y + 14, right, y + 14, kind="table-rule")
        for i, row in enumerate(rows):
            top = y + 14 + i * row_h
            yy = top + row_h / 2 + 5
            for j, value in enumerate(row):
                cls = "body mono" if j == 0 else ("body amber" if color_last and j == len(row) - 1 and "unknown" in value.lower() else "body")
                self.txt(xpos[j], yy, value, cls)
            self.line(left, top + row_h, right, top + row_h, kind="table-rule")

    def field(self, x: int, y: int, label: str, value: str, w: int = 400, tone: str = "") -> None:
        self.txt(x, y, label, "column-label")
        self.add('<g data-ui="input">')
        self.rect(x, y + 10, w, 43, "#FBFCFB", "#E0E7E1", 5)
        self.txt(x + 13, y + 38, value, f"body {tone}".strip())
        self.add('</g>')

    def note(self, x: int, y: int, w: int, lines: tuple[str, ...], tone: str = "blue") -> None:
        colors = {"blue": ("#F2F7F9", "#CFE0E7"), "amber": ("#FFF8EB", "#EBD8B3"), "green": ("#EEF8F2", "#CBE6D3")}
        fill, stroke = colors[tone]
        self.rect(x, y, w, 24 + 19 * len(lines), fill, stroke, 6)
        for i, line in enumerate(lines):
            self.txt(x + 14, y + 23 + i * 19, line, "small")

    def step(self, x: int, y: int, number: int, title: str, detail: str, tone: str = "green") -> None:
        fill = {"green": "#2AA875", "amber": "#D79B3B", "neutral": "#A4AEA7"}[tone]
        self.circle(x + 13, y + 13, 13, fill)
        self.txt(x + 13, y + 18, str(number), "small white", "middle")
        self.txt(x + 37, y + 11, title, "body")
        self.txt(x + 37, y + 31, detail, "small muted")

    def header(self, active: str) -> None:
        compound, transform = logo_geometry()
        self.add('<rect x="0" y="0" width="1586" height="58" fill="#FFFFFF"/>')
        self.line(0, 57, 1586, 57)
        self.add(f'<svg x="18" y="8" width="39" height="39" viewBox="127 112 1000 1000"><g transform="{transform}"><path d="{compound}" fill="#252927" fill-rule="evenodd" clip-rule="evenodd"/></g></svg>')
        self.txt(65, 36, "LOOM", "section")
        section = "services" if active == "policies" else "releases" if active.startswith("releases-") or active == "deployments" else active
        for label, key, x, width, icon, target in NAV:
            selected = section == key
            marker = {"services": "intent-entry", "administration": "administration-entry"}.get(key, "main-nav")
            self.add(f'<a href="{target}" data-ui="{marker}" aria-current="{"page" if selected else "false"}">')
            self.rect(x - 8, 0, width, 57, "transparent", "none", 0)
            self.add(f'<use href="#{icon}" x="{x}" y="20" width="15" height="15" class="{"nav-active" if selected else "nav-icon"}"/>')
            self.txt(x + 21, 34, label, "nav tab-current" if selected else "nav muted")
            if selected:
                self.add(f'<line x1="{x - 8}" y1="57" x2="{x - 8 + width}" y2="57" stroke="{ACTION_GREEN}" stroke-width="2"/>')
            self.add('</a>')
        self.icon("icon-node", 1285, 22, 14)
        self.txt(1307, 34, "demo-control-a", "small muted")
        self.add('<use href="#icon-lock" x="1450" y="20" width="14" height="14" class="nav-icon"/>')
        self.txt(1470, 34, "Admin view", "small muted")

    def render(self) -> str:
        description = f"Loom control center: {self.name}."
        body = "\n  ".join(self.layout_parts())
        height = self.height - PAGE_SHIFT
        return f'''<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="{SVG_NS}" xmlns:xlink="http://www.w3.org/1999/xlink" width="1586" height="{height}" viewBox="0 0 1586 {height}" role="{self.role}" aria-labelledby="svg-title svg-desc">
  <title id="svg-title">{escape(self.name)} — Loom control center</title>
  <desc id="svg-desc">{escape(description)}</desc>
  <defs>
    <marker id="route-arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto" markerUnits="strokeWidth"><path d="M0 0L8 4L0 8Z" fill="{ROUTE_BLUE}"/></marker>
    <symbol id="icon-grid" viewBox="0 0 16 16"><rect x="1.5" y="1.5" width="5" height="5" rx="1"/><rect x="9.5" y="1.5" width="5" height="5" rx="1"/><rect x="1.5" y="9.5" width="5" height="5" rx="1"/><rect x="9.5" y="9.5" width="5" height="5" rx="1"/></symbol>
    <symbol id="icon-node" viewBox="0 0 16 16"><rect x="2" y="2" width="12" height="5" rx="1"/><rect x="2" y="9" width="12" height="5" rx="1"/><circle cx="4" cy="4.5" r=".6"/><circle cx="4" cy="11.5" r=".6"/></symbol>
    <symbol id="icon-topology" viewBox="0 0 16 16"><path d="M4 4l4 4 4-4M8 8v4"/><circle cx="3" cy="3" r="1.7"/><circle cx="13" cy="3" r="1.7"/><circle cx="8" cy="13" r="1.7"/></symbol>
    <symbol id="icon-path" viewBox="0 0 16 16"><path d="M2 4h4c3 0 2 8 5 8h3M2 12h3c3 0 2-8 5-8h4"/></symbol>
    <symbol id="icon-service" viewBox="0 0 16 16"><rect x="2" y="2" width="12" height="12" rx="2"/><path d="M5 5h6M5 8h6M5 11h4"/></symbol>
    <symbol id="icon-release" viewBox="0 0 16 16"><rect x="2" y="3" width="12" height="10" rx="2"/><path d="M8 5v5m-2-2 2 2 2-2"/></symbol>
    <symbol id="icon-events" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6"/><path d="M8 4v4l2.5 1.5"/></symbol>
    <symbol id="icon-signed" viewBox="0 0 16 16"><path d="M8 1.5 13 4v4c0 3-2 5-5 6.5C5 13 3 11 3 8V4Z"/><path d="m5.5 8 1.6 1.6 3.4-3.5"/></symbol>
    <symbol id="icon-lock" viewBox="0 0 16 16"><rect x="3" y="7" width="10" height="7" rx="1.5"/><path d="M5.2 7V5a2.8 2.8 0 0 1 5.6 0v2"/></symbol>
    <symbol id="icon-search" viewBox="0 0 16 16"><circle cx="7" cy="7" r="4.5"/><path d="m10.5 10.5 3 3"/></symbol>
    <symbol id="icon-terminal" viewBox="0 0 16 16"><rect x="1.5" y="2" width="13" height="12" rx="2"/><path d="m4 5 3 3-3 3m5 0h3"/></symbol>
    <symbol id="icon-code" viewBox="0 0 16 16"><path d="m5.5 3-4 5 4 5m5-10 4 5-4 5M9.5 2l-3 12"/></symbol>
    <symbol id="icon-qr" viewBox="0 0 16 16"><path d="M2 2h4v4H2zm8 0h4v4h-4zM2 10h4v4H2zm8 0v2m3-2v4m-3 0h2"/></symbol>
    <symbol id="icon-phone" viewBox="0 0 16 16"><rect x="4" y="1" width="8" height="14" rx="2"/><path d="M7 3h2M7 13h2"/></symbol>
    <symbol id="icon-globe" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6"/><ellipse cx="8" cy="8" rx="2.5" ry="6"/><path d="M2 8h12"/></symbol>
    <symbol id="icon-expand" viewBox="0 0 16 16"><path d="M6 2H2v4m8-4h4v4M2 10v4h4m8-4v4h-4"/></symbol>
    <symbol id="icon-chevron" viewBox="0 0 16 16"><path d="m4 6 4 4 4-4"/></symbol>
    <symbol id="icon-filter" viewBox="0 0 16 16"><path d="M2 4h12M4 8h8m-6 4h4"/></symbol>
    <style><![CDATA[{STYLE}]]></style>
  </defs>
  {body}
</svg>
'''


def status_strip(c: Canvas, metrics: list[tuple[str, str, str]]) -> None:
    c.rect(24, 196, 1538, 83, panel=True)
    width = 1538 / len(metrics)
    for i, (label, value, caption) in enumerate(metrics):
        x = 44 + i * width
        c.txt(x, 219, label, "column-label muted")
        c.txt(x, 244, value, "metric numeric")
        c.txt(x, 264, caption, "small muted")
        if i:
            c.line(24 + i * width, 196, 24 + i * width, 279, kind="panel-column")


def tabs(c: Canvas, items: tuple[str, ...], selected: str, y: int = 305) -> None:
    x = 25
    for item in items:
        c.txt(x, y, item, "body" if item == selected else "body muted")
        if item == selected:
            c.add(f'<line x1="{x}" y1="{y+12}" x2="{x+len(item)*8}" y2="{y+12}" stroke="#2AA875" stroke-width="2"/>')
        x += max(110, len(item) * 9 + 30)
    c.line(24, y + 13, 1562, y + 13)


def intent_tabs(c: Canvas, selected: str, y: int = 208) -> None:
    """The three current access-configuration views."""
    c.line(24, y + 13, 1562, y + 13)
    for x, width, label, target in (
        (24, 96, "Services", "05-services.svg"),
        (128, 96, "Policies", "06-policies.svg"),
        (232, 126, "Private DNS", "05-services-dns.svg"),
    ):
        active = label == selected
        c.add(f'<a href="{target}" data-ui="intent-tab" aria-current="{"page" if active else "false"}">')
        c.rect(x, y - 26, width, 39, "transparent", "none", 0)
        c.txt(x + 14, y, label, "body tab-current" if active else "body muted")
        if active:
            c.line(x, y + 13, x + width, y + 13, cls="intent-selected")
        c.add('</a>')
    c.add(f'<style>.intent-selected{{stroke:{ACTION_GREEN};stroke-width:2}}[data-ui="intent-tab"]:focus-visible text{{text-decoration:underline}}</style>')


def workspace_surface(c: Canvas, x: int, y: int, w: int, h: int, *, sidebar: bool = False, before: int | None = None) -> None:
    """One container for a navigation rail or complete workspace content."""
    surface = f'<rect data-ui="workspace-surface" data-surface="{"navigation" if sidebar else "content"}" x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{"#F7F9F7" if sidebar else "#FFFFFF"}" stroke="#E2E6E3"/>'
    if before is None:
        c.add(surface)
    else:
        c.parts.insert(before, surface)


def workspace_section(c: Canvas, x: int, y: int, w: int, label: str, icon: str, note: str = "",
                      *, tone: str = "muted", first: bool = False) -> None:
    if not first:
        c.rect(x + 1, y, w - 2, 42, "#F4F8F5", "none", 0)
        c.line(x, y, x + w, y, kind="section-rule")
    c.line(x, y + 42, x + w, y + 42, kind="section-rule")
    c.icon(icon, x + 24, y + 13)
    c.txt(x + 48, y + 27, label, "section")
    if note:
        c.txt(x + w - 24, y + 27, note, "small " + tone, "end")


WORKSPACE_HEADING = (80, 118, 146)
WORKSPACE_X, WORKSPACE_RAIL_W, WORKSPACE_RIGHT_EDGE = 24, 300, 1562
WORKSPACE_RAIL_EDGE = WORKSPACE_X + WORKSPACE_RAIL_W
WORKSPACE_MAIN_X = WORKSPACE_RAIL_EDGE + 24
WORKSPACE_MAIN_W = WORKSPACE_RIGHT_EDGE - WORKSPACE_MAIN_X
WORKSPACE_LEFT, WORKSPACE_RIGHT = WORKSPACE_MAIN_X + 24, WORKSPACE_RIGHT_EDGE - 24
LIST_CONTROL_HEIGHT, LIST_CONTROL_GAP = 36, 12
TABLE_ROW_HEIGHT, TABLE_DETAIL_ROW_HEIGHT = 36, 56


@cache
def earth_dots() -> tuple[tuple[float, float], ...]:
    # Use the same Natural Earth land dots as the interactive globe.
    asset = ROOT / "internal/control/static/earth-data.js"
    prefix = "export const earthDots="
    row = next(line for line in asset.read_text(encoding="utf-8").splitlines() if line.startswith(prefix))
    return tuple(tuple(point) for point in json.loads(row.removeprefix(prefix).removesuffix(";")))


def network_graph(c: Canvas, x: int, y: int, w: int, h: int, *, overview: bool = False) -> None:
    """Draw the fixed demo view of the point globe on the page's diagram surface."""
    c.add('<g data-ui="earth-globe">')
    c.rect(x, y, w, h, "#F4F8F5", PANEL_BORDER)
    c.add('<defs><pattern id="earth-grid" width="36" height="36" patternUnits="userSpaceOnUse">'
          '<path d="M0 36V0H36" fill="none" stroke="#DFE9E1" stroke-width=".6"/></pattern></defs>')
    c.rect(x + 1, y + 1, w - 2, h - 2, "url(#earth-grid)", "none", 8)
    cx, cy = x + w / 2, y + h * .49
    radius = min(h / 2 - 36, w / 2 - 106)
    c.circle(cx, cy, radius, "#E7F1EB", "#E0EBE3")
    center_lon, center_lat = math.radians(83), math.radians(23)
    sin_center, cos_center = math.sin(center_lat), math.cos(center_lat)
    dots = [[] for _ in range(4)]
    for longitude, latitude in earth_dots():
        lon, lat = math.radians(longitude) - center_lon, math.radians(latitude)
        sin_lat, cos_lat = math.sin(lat), math.cos(lat)
        depth = sin_center * sin_lat + cos_center * cos_lat * math.cos(lon)
        if depth <= 0:
            continue
        px = cx + radius * cos_lat * math.sin(lon)
        py = cy - radius * (cos_center * sin_lat - sin_center * cos_lat * math.cos(lon))
        dots[min(3, int(depth * 4))].append(f"M{px:.1f} {py:.1f}h.02")
    for strength, marks in enumerate(dots):
        size = (.8 + strength * .28) * min(1.2, radius / 155)
        opacity = .22 + strength * .15
        c.add(f'<path data-ui="globe-land" d="{" ".join(marks)}" fill="none" stroke="#519172" '
              f'stroke-width="{size:.2f}" stroke-linecap="round" opacity="{opacity:.2f}"/>')

    nodes = (
        ("demo-phone-f", -.69, -.15, "access", "left", False),
        ("demo-control-a", -.23, -.39, "control and forward", "top", True),
        ("demo-egress-e", .57, -.33, "internet egress", "right", True),
        ("demo-forward-b", .44, .27, "forward", "right", False),
        ("demo-forward-c", -.46, .41, "forward and LAN gateway", "left", True),
        ("demo-control-b", .02, .73, "control and forward", "right", False),
    )
    positions = {name: (cx + radius * dx, cy + radius * dy) for name, dx, dy, *_ in nodes}
    green, amber, red, gray = "#287E57", "#A66A14", "#B05F50", "#8E9B93"
    connections = (
        ("demo-control-a", "demo-egress-e", amber, "", 1),
        ("demo-control-a", "demo-forward-b", green, "6 4", 1),
        ("demo-control-a", "demo-forward-c", green, "6 4", 1),
        ("demo-control-a", "demo-control-b", gray, "12 6", 1),
        ("demo-egress-e", "demo-forward-b", green, "6 4", 1),
        ("demo-egress-e", "demo-control-b", gray, "12 6", 1),
        ("demo-forward-c", "demo-control-b", gray, "12 6", 1),
        ("demo-forward-b", "demo-control-b", green, "6 4", 1),
        ("demo-phone-f", "demo-control-a", green, "6 4", 2),
    )
    def probe_stroke(path: str, color: str, dash: str = "", width: int = 1, attrs: str = "") -> None:
        pattern = f' stroke-dasharray="{dash}"' if dash else ""
        if dash == "1 5":
            pattern += ' stroke-linecap="round"'
        c.add(f'<path{attrs} d="{path}" fill="none" stroke="{color}" stroke-width="{width}"{pattern}/>')

    for origin, destination, color, dash, width in connections:
        ax, ay = positions[origin]
        bx, by = positions[destination]
        probe_stroke(f"M{ax} {ay}Q{(ax + bx) / 2} {(ay + by) / 2 - 22} {bx} {by}",
                     color, dash, width, f' data-ui="node-pair" data-from="{origin}" data-to="{destination}"')
    for name, _, _, role, side, current in nodes:
        nx, ny = positions[name]
        c.add(f'<g data-ui="globe-node" data-node="{name}"><title>{escape(display_text(name))}, {role}</title>')
        c.circle(nx, ny, 5, "#FFFFFF")
        c.circle(nx, ny, 3.5, "#2B9067" if current else "#A5B4AC")
        label_w = len(display_text(name)) * 7 + 18
        label_x = nx - label_w - 9 if side == "left" else nx - label_w / 2 if side == "top" else nx + 9
        label_y = ny - 30 if side == "top" else ny - 11
        c.rect(label_x, label_y, label_w, 22, "#F8FBF8", "#DCE7DF", 3)
        c.txt(label_x + 8, label_y + 15, name, "tiny mono")
        c.add('</g>')

    c.icon("icon-globe", x + 24, y + 22)
    c.txt(x + 48, y + 35, "Network topology", "section")
    c.txt(x + 24, y + 57, f"{len(nodes)} nodes · {len(connections)} connections", "small muted")
    c.circle(x + 27, y + h - 66, 3, "#2B9067")
    c.txt(x + 37, y + h - 62, "Running", "tiny muted")
    c.circle(x + 109, y + h - 66, 3, "#A5B4AC")
    c.txt(x + 119, y + h - 62, "Runtime unknown", "tiny muted")
    for offset, color, dash, label in (
        (24, green, "", "Success"), (108, amber, "", "Some failed"),
        (210, red, "1 5", "All failed"), (304, gray, "12 6", "Unknown"),
    ):
        probe_stroke(f"M{x + offset} {y + h - 46}h20", color, dash)
        c.txt(x + offset + 27, y + h - 42, label, "tiny muted")
    for offset, dash, width, label in (
        (24, "", 1, "Both ways"), (108, "6 4", 1, "One way"), (210, "12 6", 1, "Unconfirmed"),
        (314, "", 2, "Selected first hop"),
    ):
        probe_stroke(f"M{x + offset} {y + h - 26}h20", gray, dash, width)
        c.txt(x + offset + 27, y + h - 22, label, "tiny muted")
    if overview:
        flow_link(c, x + w - 24, y + 35, "Open Topology", "/topology", anchor="end", href="03-topology.svg")
    c.txt(x + w - 24, y + h - 49, "Demo positions · Natural Earth", "tiny muted", "end")
    flow_link(c, x + w - 24, y + h - 28, "Interactive globe", "/topology", anchor="end", href="03-topology-globe.html")
    c.add('</g>')


def search_control(c: Canvas, x: int, y: int, w: int, placeholder: str, *, height: int = 38) -> None:
    c.rect(x, y, w, height, "#F8FAF8", "#E1E7E2", 5)
    c.add(f'<use href="#icon-search" x="{x+11}" y="{y+(height-16)//2}" width="15" height="15" class="nav-icon"/>')
    c.txt(x + 35, y + height // 2 + 5, placeholder, "small muted")


def traffic_chart(c: Canvas, x: int, y: int, w: int, h: int,
                  series: tuple[tuple[tuple[int | None, ...], str], ...]) -> None:
    """Hourly counter increments, with explicit gaps and a shared numeric axis."""
    maximum = max((value for values, _ in series for value in values if value is not None), default=0)
    limit = max(1024**3, math.ceil(maximum / 1024**3) * 1024**3)
    c.add('<g data-ui="traffic-chart">')
    for fraction in (0, .5, 1):
        yy = y + h * (1 - fraction)
        c.add(f'<line x1="{x}" y1="{yy}" x2="{x+w}" y2="{yy}" stroke="#E9EEE9"/>')
    c.txt(x - 8, y + 4, f"{limit / 1024**3:g}", "micro muted", "end")
    c.txt(x - 8, y + h + 3, "0", "micro muted", "end")
    c.txt(x, y - 12, "GiB / hour", "micro muted")
    pitch = w / 24
    group_width = pitch * .72
    bar_width = group_width / len(series)
    for index in range(24):
        xx = x + pitch * index + (pitch - group_width) / 2
        if all(values[index] is None for values, _ in series):
            c.add(f'<rect data-ui="traffic-gap" x="{xx:.2f}" y="{y+4}" width="{group_width:.2f}" height="{h-4}" rx="1" fill="#FAFBFA" stroke="#BFC9C2" stroke-dasharray="2 3"><title>No valid counter deltas · unknown</title></rect>')
            continue
        for offset, (values, color) in enumerate(series):
            value = values[index]
            if value is None:
                continue
            bar_h = h * value / limit
            c.add(f'<rect x="{xx + offset * bar_width:.2f}" y="{y+h-bar_h:.2f}" width="{bar_width-.5:.2f}" height="{bar_h:.2f}" rx="1" fill="{color}"><title>{index:02d}:00 · {byte_size(value)}</title></rect>')
    for xx, label, anchor in ((x, "24h ago", "start"), (x + w / 2, "12h", "middle"), (x + w, "now", "end")):
        c.txt(xx, y + h + 19, label, "micro muted", anchor)
    c.add('</g>')


def runtime_spark(c: Canvas, x: int, y: int, w: int, h: int, device: str) -> None:
    c.add('<g data-ui="runtime-history">')
    for index, state in enumerate(RUNTIME_HISTORY[device]):
        color = {"running": "#64B88E", "failed": "#C87171", None: "#FAFBFA"}[state]
        label = state or "unknown · no valid runtime sample"
        c.add(f'<rect data-ui="runtime-hour" x="{x + index * w / 24:.2f}" y="{y}" width="{w / 24 - 2:.2f}" height="{h}" rx="1.5" fill="{color}" stroke="{color if state else "#BFC9C2"}"><title>{24-index}h–{23-index}h ago · last valid runtime sample: {escape(label)}</title></rect>')
    c.txt(x, y + h + 19, "24h ago", "micro muted")
    c.txt(x + w - 2, y + h + 19, "now", "micro muted", "end")
    c.add('</g>')


def traffic_spark(c: Canvas, x: int, y: int, w: int, h: int, device: str) -> None:
    """Per-device RX/TX trend; paired bars share a scale, gaps stay visible."""
    series = (("RX", traffic_series(device=device, direction="rx"), "#5D89C5"),
              ("TX", traffic_series(device=device), "#61BC92"))
    limit = max((value for _, values, _ in series for value in values if value is not None), default=0) or 1
    c.add('<g data-ui="traffic-sparkline">')
    c.add(f'<line x1="{x}" y1="{y+h}" x2="{x+w}" y2="{y+h}" stroke="#E5EAE6"/>')
    pitch = w / 24
    bar_width = pitch * .34
    for index in range(24):
        for offset, (direction, values, color) in enumerate(series):
            value = values[index]
            xx = x + index * pitch + offset * bar_width
            label = f"{24-index}h–{23-index}h ago · {direction} · "
            if value is None:
                c.add(f'<rect data-ui="traffic-gap" x="{xx:.2f}" y="{y+2}" width="{bar_width-.4:.2f}" height="{h-2}" rx=".7" fill="#FAFBFA" stroke="#BFC9C2" stroke-dasharray="2 3"><title>{label}unknown · no valid deltas</title></rect>')
            elif value == 0:
                c.add(f'<line data-ui="traffic-zero" x1="{xx:.2f}" y1="{y+h}" x2="{xx+bar_width-.4:.2f}" y2="{y+h}" stroke="{color}" stroke-width="1.5"><title>{label}0 bytes observed</title></line>')
            else:
                bar_h = h * value / limit
                c.add(f'<rect x="{xx:.2f}" y="{y+h-bar_h:.2f}" width="{bar_width-.4:.2f}" height="{bar_h:.2f}" rx=".7" fill="{color}"><title>{label}{value:,} bytes observed</title></rect>')
    for offset, (direction, values, color) in enumerate(series):
        xx = x + offset * (w / 2 + 5)
        c.rect(xx, y + h + 13, 6, 6, color, "none", 1)
        c.txt(xx + 12, y + h + 20, f"{direction} {byte_size(traffic_total(values))}", "tiny muted")
    c.add('</g>')


def link_status_spark(c: Canvas, x: int, y: int, w: int, h: int, link_id: str) -> None:
    c.add('<g data-ui="link-status-history">')
    for index, state in enumerate(LINK_HISTORY[link_id]):
        color = {"available": "#64B88E", "unavailable": "#C87171", None: "#FAFBFA"}[state]
        label = state or "unknown · no valid link sample"
        c.add(f'<rect data-ui="link-status-hour" data-state="{state or "unknown"}" x="{x + index * w / 24:.2f}" y="{y}" width="{w / 24 - 2:.2f}" height="{h}" rx="1.5" fill="{color}" stroke="{color if state else "#BFC9C2"}"><title>{24-index}h–{23-index}h ago · last valid link sample: {escape(label)}</title></rect>')
    c.txt(x, y + h + 19, "24h ago", "micro muted")
    c.txt(x + w - 2, y + h + 19, "now", "micro muted", "end")
    c.add('</g>')


def link_traffic_spark(c: Canvas, x: int, y: int, w: int, h: int, link_id: str) -> None:
    """Both endpoints' TX per hour, from the same input as the selected chart."""
    values = traffic_series(link_id=link_id)
    limit = max((value for value in values if value is not None), default=0) or 1
    c.add('<g data-ui="link-traffic-history">')
    c.add(f'<line x1="{x}" y1="{y+h}" x2="{x+w}" y2="{y+h}" stroke="#E5EAE6"/>')
    pitch = w / 24
    bar_width = pitch * .7
    for index, value in enumerate(values):
        xx = x + index * pitch
        label = f"{24-index}h–{23-index}h ago · endpoint TX · "
        if value is None:
            c.add(f'<rect data-ui="traffic-gap" x="{xx:.2f}" y="{y+2}" width="{bar_width:.2f}" height="{h-2}" rx="1" fill="#FAFBFA" stroke="#BFC9C2" stroke-dasharray="2 3"><title>{label}unknown · no valid deltas</title></rect>')
        elif value == 0:
            c.add(f'<line data-ui="traffic-zero" x1="{xx:.2f}" y1="{y+h}" x2="{xx+bar_width:.2f}" y2="{y+h}" stroke="#61BC92" stroke-width="1.5"><title>{label}0 bytes observed</title></line>')
        else:
            bar_h = h * value / limit
            c.add(f'<rect x="{xx:.2f}" y="{y+h-bar_h:.2f}" width="{bar_width:.2f}" height="{bar_h:.2f}" rx="1" fill="#61BC92"><title>{label}{value:,} bytes observed</title></rect>')
    total = traffic_total(values)
    c.txt(x, y + h + 20, f"TX {byte_size(total)}", "tiny muted" if total is not None else "tiny amber")
    coverage = sum(value is not None for value in values)
    c.txt(x + w, y + h + 20, f"{coverage} / 24 h with deltas", "tiny muted", "end")
    c.add('</g>')


def overview() -> Canvas:
    c = Canvas("overview", "Network overview", "Current device reports, service paths and deployments.",
               "live network", "overview", show_status=False, heading_baselines=WORKSPACE_HEADING)
    c.txt(1562, 170, "Current view on demo-control-a", "small muted", "end")
    left_x, left_width = 24, 988
    gap = 16
    left_edge = left_x + left_width
    right_x, right_edge = left_edge + gap, 1562
    right_width = right_edge - right_x
    status_strip(c, [("Devices", "6", "registered identities"), ("Control members", "2", "verified member chain"), ("Business probes", "1 available", "1 unknown"), ("Applied readback", "1 / 5", "matching current reports")])
    network_graph(c, left_x, 297, left_width, 450, overview=True)

    c.card(right_x, 297, right_width, 174, "WireGuard traffic", "endpoint TX deltas · 24h")
    traffic = traffic_series()
    c.txt(1050, 375, "Observed WG TX", "column-label muted")
    c.txt(1050, 405, byte_size(traffic_total(traffic)), "metric")
    c.txt(1050, 433, "22 / 24 h with deltas", "small muted")
    c.txt(1050, 453, "Unobserved intervals: unknown", "tiny muted")
    traffic_chart(c, 1270, 382, 269, 50, ((traffic, "#61BC92"),))

    c.card(right_x, 487, right_width, 142, "Release and application")
    c.txt(1050, 563, "Signed catalog", "body")
    c.txt(1540, 563, "Verified", "small green", "end")
    c.txt(1050, 595, "Expected components applied", "body")
    c.txt(1540, 595, "1 of 5 devices", "small amber numeric", "end")
    flow_link(c, 1540, 615, "Device versions", "/deployments", anchor="end", href="07-releases-deployments.svg")

    c.card(right_x, 645, right_width, 102, "Known issuer frontiers", "local verified sequences")
    c.txt(1050, 719, "demo-control-a · 24", "small mono")
    c.txt(1210, 719, "demo-control-b · 18", "small mono")
    c.txt(1540, 719, "Peer delivery unknown", "small amber", "end")

    lower_top = 763
    path_height = 216
    events_top = lower_top + path_height + gap
    events_height = 140
    lower_bottom = events_top + events_height
    c.card(left_x, lower_top, left_width, lower_bottom - lower_top, "Devices", "observed interface counters · 24h")
    device_rows = []
    for device, runtime in (("demo-control-a", "running"), ("demo-control-b", "unknown"),
                            ("demo-forward-b", "unknown"), ("demo-forward-c", "running"),
                            ("demo-egress-e", "running"), ("demo-phone-f", "unknown")):
        tx = traffic_total(traffic_series(device=device))
        rx = traffic_total(traffic_series(device=device, direction="rx"))
        pair = f"{rx / 1024**3:.1f} / {tx / 1024**3:.1f} GiB" if tx is not None and rx is not None else "unknown"
        device_rows.append((device, "effective", pair, runtime))
    table_y = lower_top + 74
    device_row_height = (lower_bottom - table_y - 14 - 20) // len(device_rows)
    c.rows(left_x + 22, table_y, (250, 190, 344, 160), ("Device", "Authorization", "WG RX / TX", "Runtime"), device_rows, device_row_height, True, edges=(left_x, left_edge))
    c.card(right_x, lower_top, right_width, path_height, "Service paths", "device · demo-phone-f")
    c.rows(right_x + 22, table_y, (118, 170, 116, 86), ("Service", "Selection", "Business", "Intent"), [
        ("demo-video", "via demo-egress-e", "available", "effective"),
        ("demo-work", "none · suspended", "unknown", "conflict"),
        ("demo-private", "none · no grant", "unknown", "effective"),
    ], 36, True, edges=(right_x, right_edge))

    c.card(right_x, events_top, right_width, events_height, "Recent events")
    c.txt(1403, events_top + 32, EVENT_AS_OF.strftime("Last hour · as of %H:%M UTC"), "small muted", "end")
    flow_link(c, right_edge - 22, events_top + 32, "View all events", "/events", anchor="end", href="08-events.svg")
    window_start = EVENT_AS_OF - timedelta(hours=1)
    recent = [entry for entry in event_drawing_records(EVENT_AS_OF) if window_start <= entry["received"] < EVENT_AS_OF]
    colors = {kind: color for kind, _, color in EVENT_TYPES}
    for index, record in enumerate(reversed(recent[-3:])):
        y = events_top + 72 + index * 22
        c.add(f'<g data-ui="overview-event" data-event="{record["id"]}" data-received="{record["received"].isoformat()}">')
        c.circle(right_x + 24, y - 4, 3, colors[record["kind"]])
        c.txt(right_x + 37, y, record["received"].strftime("%H:%M:%S"), "tiny mono muted")
        c.txt(right_x + 108, y, record["display"][0], "small")
        c.add('</g>')
    c.fit_height(lower_bottom + 24)
    return c


def nodes() -> Canvas:
    c = Canvas("nodes", "Devices", "Device status, service access and traffic trends in one place.", "inventory", "nodes", height=1120)
    status_strip(c, [("Device identities", "6", "same ID across roles"), ("Control members", "2", "majority certificate"), ("Observed running", "3", "fresh runtime reports"), ("Runtime unknown", "3", "no inferred process state")])
    c.add('<a href="02-nodes-add-ssh.svg">')
    c.button(1438, 106, 124, "+ Add device", True, height=40)
    c.add('</a>')
    tabs(c, ("All devices", "Control members", "Needs attention"), "All devices")
    c.card(24, 335, 1538, 761, "Device inventory", "24h history · hourly samples")
    search_control(c, 46, 399, 356, "Node, policy or platform")
    flow_input(c, 418, 397, 134, "All roles", dropdown=True)
    flow_input(c, 564, 397, 148, "All platforms", dropdown=True)
    flow_input(c, 724, 397, 152, "Any runtime", dropdown=True)
    c.txt(1538, 424, "6 devices", "small muted numeric", "end")
    c.line(24, 453, 1562, 453, kind="panel-section")
    headings = ((47, "Device"), (265, "Runtime and report"),
                (520, "Roles and authorization"), (749, "Service and policy"),
                (969, "Status · 24h"), (1210, "Transfer · 24h"))
    for xx, label in headings:
        c.txt(xx, 479, label, "column-label muted")
    c.line(24, 493, 1562, 493, kind="table-rule")
    inventory = (
        ("demo-control-a", "Linux · member", "control + forward", "none", "effective", "Running", "Reported 18s ago", "Current runtime report"),
        ("demo-control-b", "Linux · member", "control + forward", "none", "effective", "Unknown", "No current report", "Runtime View unavailable"),
        ("demo-forward-b", "Linux · relay", "forward", "none", "effective", "Unknown", "Last report 1h ago", "Report expired"),
        ("demo-forward-c", "Linux · gateway", "forward", "none", "effective", "Running", "Reported 12s ago", "Current runtime report"),
        ("demo-egress-e", "Linux · exit", "forward + internet_egress", "none", "effective", "Running", "Reported 21s ago", "Current runtime report"),
        ("demo-phone-f", "Android · access", "access", "demo-video / demo-policy", "effective", "Unknown", "No current runtime report", ""),
    )
    for i, (name, platform, roles, grant, auth, runtime, age, detail) in enumerate(inventory):
        top = 493 + i * 88
        yy = top + 29
        if i == 3:
            c.rect(25, top, 1536, 88, SELECTED_BG, "none", 0)
            c.rect(25, top, 3, 88, ROUTE_BLUE, "none", 0)
        c.circle(53, yy - 5, 4, "#2AA875" if runtime == "Running" else "#A5B4AC")
        if i == 3:
            c.add('<a href="02-nodes-detail.svg" aria-label="Open relay-west details">')
        c.txt(66, yy, name, "body mono")
        if i == 3:
            c.add('</a>')
        c.txt(66, yy + 20, platform, "tiny muted")
        if roles == "forward + internet_egress":
            c.txt(520, yy - 1, "forward", "body")
            c.txt(520, yy + 17, "+ internet_egress", "body")
        else:
            c.txt(520, yy, roles, "body")
        c.txt(520, top + 68, f"Authorization {auth}", "tiny green")
        if grant == "none":
            c.txt(749, yy, "No policy", "small muted")
        else:
            service, policy = grant.split(" / ")
            c.txt(749, yy, service, "body")
            c.txt(749, yy + 21, policy, "small muted")
            c.txt(749, yy + 40, "Probe available", "tiny green")
        c.txt(265, yy, runtime, "body green" if runtime == "Running" else "body muted")
        c.txt(265, yy + 19, age, "tiny muted numeric")
        if detail:
            c.txt(265, yy + 38, detail, "tiny muted")
        runtime_spark(c, 969, top + 27, 204, 18, name)
        traffic_spark(c, 1210, top + 16, 280, 33, name)
        c.txt(1534, yy + 16, "›", "metric muted", "middle")
        c.line(24, top + 88, 1562, top + 88, kind="table-rule")
    for xx, label, fill, stroke in ((47, "Running sample", "#64B88E", "#64B88E"),
                                     (181, "Reported failure", "#C87171", "#C87171"),
                                     (325, "Unknown", "#FAFBFA", "#BFC9C2")):
        c.rect(xx, 1040, 7, 12, fill, stroke, 1)
        c.txt(xx + 14, 1050, label, "tiny muted")
    c.txt(457, 1050, "Last valid runtime sample in each hour", "tiny muted")
    c.txt(1539, 1050, "Traffic totals in GiB, with a per-device scale", "tiny muted", "end")
    c.txt(47, 1077, "Ordinary grants can be accepted locally; control retirement and whole-node deletion require old-member majority.", "tiny muted")
    return c


def topology() -> Canvas:
    c = Canvas("topology", "Network topology", "Inspect transport probes and the reported Service first hop.",
               "network / topology", "topology", show_status=False, heading_baselines=WORKSPACE_HEADING)
    c.role = "group"
    selected = link_stats("demo-link-wg")
    # An independent synthetic reverse observation, never inferred from forward.
    reverse_samples = (40, 41, 39, 40, 38, 43, 39, 41, 40, 42, 39, 40)
    reverse_percentiles = rtt_percentiles(reverse_samples)
    reverse = {"source": "demo-egress-e", "target": "demo-control-a", "age": "21s ago",
               "latency": reverse_samples[-1], "variation": reverse_percentiles[1] - reverse_percentiles[0],
               "rate": observed_rate_mbps(((180_000_000, 150), (180_000_000, 150))),
               "coverage": 300, "samples": len(reverse_samples), "p50": reverse_percentiles[0], "p95": reverse_percentiles[1]}
    c.txt(1562, 142, "9 connections · 12 directional candidates", "small", "end")
    c.circle(1278, 166, 3, "#3BAA79")
    c.txt(1289, 170, "8 available", "small green")
    c.circle(1372, 166, 3, "#B05F50")
    c.txt(1383, 170, "1 unavailable", "small muted")
    c.circle(1485, 166, 3, "#B3BEB6")
    c.txt(1562, 170, "3 unknown", "small muted", "end")

    controls_y, search_width, service_width = 200, 300, 218
    search_control(c, 24, controls_y, search_width, "Find a device or LinkID", height=LIST_CONTROL_HEIGHT)
    select_x = 24 + search_width + LIST_CONTROL_GAP
    menus: list[PreviewMenu] = []
    preview_select(c, menus, "topology-service", select_x, controls_y, service_width,
                   tuple(f"Service: {service}" for _, service, _ in PATH_SUMMARY_SERVICES))
    path_x = select_x + service_width + LIST_CONTROL_GAP
    c.rect(path_x, controls_y, 136, LIST_CONTROL_HEIGHT, "#FFFFFF", "#DAE3DC", 5)
    c.rect(path_x + 12, controls_y + 11, 14, 14, "#2A9066", "#2A9066", 3)
    c.txt(path_x + 19, controls_y + 22, "✓", "tiny white", "middle")
    c.txt(path_x + 34, controls_y + 22, "Selected path", "small")
    # The globe and the directional detail surface share the same top and bottom.
    stage_y = controls_y + LIST_CONTROL_HEIGHT + 16
    stage_h = 596
    network_graph(c, 24, stage_y, 788, stage_h)
    workspace_surface(c, 828, stage_y, 734, stage_h)
    workspace_section(c, 828, stage_y, 734, "Connection details", "icon-topology", "Directional · current spec", first=True)
    c.txt(852, 321, "demo-control-a ↔ demo-egress-e", "body mono")
    c.txt(1538, 321, "WireGuard relay", "small muted", "end")
    c.line(1195, 338, 1195, 553, kind="panel-section")
    for xx, measured, link_id in ((852, selected, "demo-link-wg"), (1216, reverse, "demo-link-wg-reverse")):
        c.add(f'<g data-ui="directional-observation" data-link-id="{link_id}">')
        c.txt(xx, 356, f'{measured["source"]} → {measured["target"]}', "small mono")
        c.pill(xx + 238, 338, 84, "available", "green", 24)
        for mx, heading, value, caption in ((xx, "Latency", f'{measured["latency"]} ms', "Latest WG DNS RTT"),
                                            (xx + 160, "Variation", f'{measured["variation"]} ms', "P95 − P50 · 15m")):
            c.txt(mx, 388, heading, "column-label muted")
            c.txt(mx, 419, value, "metric")
            c.txt(mx, 440, caption, "small muted")
        c.txt(xx, 468, f'From {measured["source"]} · sampled {measured["age"]}', "small muted")
        c.txt(xx, 490, "WG DNS round trip succeeded", "small muted")
        link_status_spark(c, xx, 508, 322, 16, link_id)
        c.add('</g>')
    c.txt(852, 569, "Hy2 relay · demo-control-a → demo-egress-e · available", "tiny muted")
    c.txt(1216, 569, "Hy2 relay · demo-egress-e → demo-control-a · unavailable", "tiny muted")

    workspace_section(c, 828, 582, 734, "WG sent packets", "icon-path", "Shared peer · both endpoints")
    left = traffic_series(link_id="demo-link-wg", device="demo-control-a")
    right = traffic_series(link_id="demo-link-wg", device="demo-egress-e")
    c.txt(852, 651, "Observed WG TX", "column-label muted")
    c.txt(852, 679, byte_size(traffic_total(traffic_series(link_id="demo-link-wg"))), "metric")
    for xx, endpoint, values, color, measured in ((1094, "demo-control-a", left, "#5D89C5", selected),
                                                (1328, "demo-egress-e", right, "#8CCCB0", reverse)):
        c.rect(xx, 642, 7, 7, color, "none", 1)
        c.txt(xx + 13, 652, f"{endpoint} TX", "small muted")
        c.txt(xx, 679, byte_size(traffic_total(values)), "metric")
        c.txt(xx, 701, "Current: " + rate_label(measured["rate"]), "small muted")
    traffic_chart(c, 868, 728, 670, 44, ((left, "#5D89C5"), (right, "#8CCCB0")))
    c.txt(852, 811, "22 / 24 h with deltas · latest endpoint samples", "small muted")
    c.txt(1538, 811, "Count this peer pair once", "small muted", "end")
    c.txt(852, 831, "Includes WG handshakes, keepalives and encrypted overhead. Sent bytes do not confirm delivery.", "tiny muted")

    # The table follows both panel bottoms directly, with one TX count per peer.
    relay_y = stage_y + stage_h + 16
    surface = len(c.parts)
    report_section(c, relay_y, "Connections", "icon-topology", "9 connections · 12 directional candidates")
    top = report_table_header(c, relay_y + 42, (
        (48, "Connection and directions"), (450, "Latest directional measurements"),
        (903, "Probes · 24h"), (1192, "Shared WG sent · 24h"),
    ))
    link_rows = (
        ("demo-link-wg", "demo-control-a", "demo-egress-e", "available", "current scope"),
        ("demo-link-a-b", "demo-control-a", "demo-forward-b", "available", "current scope"),
        ("demo-link-a-c", "demo-control-a", "demo-forward-c", "available", "current scope"),
        ("demo-link-a-cb", "demo-control-a", "demo-control-b", "unknown", "report missing"),
        ("demo-link-e-b", "demo-egress-e", "demo-forward-b", "available", "current scope"),
        ("demo-link-e-cb", "demo-egress-e", "demo-control-b", "unknown", "report expired"),
        ("demo-link-b-cb", "demo-control-b", "demo-forward-b", "available", "current scope"),
        ("demo-link-c-cb", "demo-forward-c", "demo-control-b", "unknown", "spec changed · old report"),
    )
    for index, (link_id, source, target, availability, evidence) in enumerate(link_rows):
        measured = link_stats(link_id)
        paired = index == 0
        row_h = 164 if paired else 64
        c.add(f'<g data-ui="link-row" data-link-id="{link_id}">')
        tooltip = f"{source} ↔ {target}; directional WG DNS; shared endpoint TX counted once"
        for value in (measured, reverse) if paired else (measured,):
            if value is not None:
                tooltip += (f'; {value["source"]} → {value["target"]} · {value["age"]}; '
                            f'latest WG DNS RTT {value["latency"]} ms; '
                            f'5m TX rate {rate_label(value["rate"])} · {value["coverage"]}/300 seconds observed; '
                            f'15m RTT: {value["samples"]} successful samples · {variation_label(value["variation"])}')
                if value["variation"] is not None:
                    tooltip += f' · P50 {value["p50"]} ms / P95 {value["p95"]} ms'
            else:
                tooltip += f'; {link_id} · {evidence} · current RTT, rate and variation unknown'
        c.add(f'<title>{escape(display_text(tooltip))}</title>')
        if paired:
            c.rect(25, top, 1536, row_h, SELECTED_BG, "none", 0)
            c.rect(25, top, 3, row_h, ROUTE_BLUE, "none", 0)
        c.txt(48, top + 23, source + (" ↔ " if paired else " → ") + target, "body")
        c.txt(48, top + 43, link_id if paired else f"{link_id} · no reverse candidate", "small mono muted")
        if paired:
            c.txt(48, top + 84, "demo-link-wg-reverse", "small mono muted")
        members = ((measured, source, target, link_id, availability),)
        if paired:
            members += ((reverse, target, source, "demo-link-wg-reverse", "available"),)
        for offset, (value, origin, destination, direction_id, state) in enumerate(members):
            yy = top + 23 + offset * 42
            if paired:
                c.txt(450, yy, origin + " → " + destination, "small muted")
            metric = f'{value["latency"]} ms · {variation_label(value["variation"])}' if value else "Unknown · " + evidence
            c.txt(450, yy + 19 if paired else top + 37, metric, "body" if value else "body muted")
            c.circle(907, yy - 4, 3, "#3BAA79" if state == "available" else "#B3BEB6")
            c.txt(918, yy, state, "small green" if state == "available" else "small muted")
            link_status_spark(c, 1000, yy - 12, 156, 12, direction_id)
        link_traffic_spark(c, 1192, top + ((96 if paired else row_h) - 44) // 2, 306, 24, link_id)
        if paired:
            c.line(48, top + 96, 1538, top + 96, kind="table-rule")
            for yy, origin, destination, state in ((top + 119, source, target, "available"),
                                                   (top + 146, target, source, "unavailable")):
                c.txt(48, yy, f"{origin} → {destination}", "small mono")
                c.txt(450, yy, "Hy2 relay echo", "small muted")
                c.txt(918, yy, state, "small")
            c.txt(1192, top + 134, "WG counters not applicable", "small muted")
        c.txt(1538, top + row_h / 2 + 5, "›", "small blue" if paired else "small faint", "end")
        top += row_h
        c.line(24, top, 1562, top, kind="table-rule")
        c.add('</g>')
    c.txt(48, top + 23, "demo-phone-f → demo-control-a", "small mono")
    c.txt(450, top + 23, "Hy2 first hop · selected", "small muted")
    c.txt(918, top + 23, "available", "small green")
    c.txt(1192, top + 23, "WG counters not applicable", "small muted")
    top += 43
    c.line(24, top, 1562, top, kind="table-rule")
    c.txt(48, top + 24, "History bars show the last valid probe in each hour. Variation is the 15m P95 − P50.", "small muted")
    c.txt(1538, top + 24, "Shared endpoint TX · counted once", "small muted", "end")
    bottom = top + 44
    workspace_surface(c, 24, relay_y, 1538, bottom - relay_y, before=surface)
    preview_menus(c, menus)
    c.fit_height(bottom + 24)
    return c


def business_history_chart(c: Canvas, x: int, y: int, w: int, h: int, *, as_of: str = "now") -> None:
    """Hourly business outcomes and successful request durations, same scope."""
    c.add(f'<g data-ui="business-history" data-device="{PATH_CONTEXT["device"]}" data-service="{PATH_CONTEXT["service"]}" data-policy="{PATH_CONTEXT["policy"]}" data-target="{PATH_CONTEXT["probe"]}" data-candidate="{PATH_CONTEXT["candidate"]}" data-window-end="{as_of}">')
    ceiling = math.ceil(max(ms for _, ms in PATH_BUSINESS_SAMPLES if ms is not None) / 50) * 50
    c.txt(x, y - 18, "HTTPS response · ms", "tiny muted")
    c.txt(x - 12, y + 4, str(ceiling), "micro muted", "end")
    c.txt(x - 12, y + h + 4, "0", "micro muted", "end")
    c.line(x, y, x + w, y)
    c.line(x, y + h, x + w, y + h)
    pitch = w / 24
    for index, (state, ms) in enumerate(PATH_BUSINESS_SAMPLES):
        xx = x + index * pitch + 3
        color = {"available": "#64B88E", "unavailable": "#C87171", "unknown": "#FAFBFA"}[state]
        description = f"{24-index}h–{23-index}h ago · {state}"
        description += f" · HTTPS {ms} ms" if ms is not None else " · no successful response duration" if state == "unavailable" else " · no valid business sample"
        if as_of != "now":
            description += f" · relative to the last report ({as_of}), not now"
        c.add(f'<g data-ui="business-hour" data-state="{state}"><title>{escape(description)}</title>')
        if ms is not None:
            bar_h = h * ms / ceiling
            c.rect(xx + 6, y + h - bar_h, pitch - 18, bar_h, "#7B9BC8", "none", 1.5)
        elif state == "unknown":
            c.add(f'<rect data-ui="business-gap" x="{xx+6:.2f}" y="{y+2}" width="{pitch-18:.2f}" height="{h-2}" rx="1.5" fill="#FAFBFA" stroke="#BFC9C2" stroke-dasharray="2 3"/>')
        else:
            mid = xx + (pitch - 6) / 2
            c.add(f'<path data-ui="business-failure" d="M{mid-4} {y+h-8}l8 8m-8 0 8-8" stroke="#C87171" stroke-width="1.5"/>')
        c.rect(xx, y + h + 22, pitch - 6, 12, color, "#BFC9C2" if state == "unknown" else color, 2)
        c.add('</g>')
    for xx, label, anchor in ((x, "24h ago" if as_of == "now" else "24h before report", "start"), (x+w/2, "12h", "middle"), (x+w, as_of, "end")):
        c.txt(xx, y + h + 62, label, "micro muted", anchor)
    c.add('</g>')


def live_path_diagram(c: Canvas, scene: str, context: dict) -> None:
    """Draw a current selection, historical route or allowed LAN preview."""
    current, lan = scene in ("current", "failed", "direct"), scene == "lan"
    historical = scene in ("pending", "expired")
    route_kind = "current-service-route" if current else "historical-service-route" if historical else "allowed-route-preview"
    candidate = "demo-office-relay-wg" if lan else context["candidate"]
    c.add(f'<g data-ui="{route_kind}" data-candidate="{candidate}" data-policy="{PATH_CONTEXT["policy"] if historical else context["policy"]}">')
    if scene == "direct":
        c.add('<g data-ui="path-segment"><path d="M163 475H1351" class="selected"/>')
        c.txt(758, 435, "Direct · no managed nodes", "tiny blue", "middle")
        c.txt(758, 455, "No target response measurement", "small amber", "middle")
        c.add('</g>')
        for x, name, role, icon in ((134, context["name"], "access", "icon-phone"), (1382, context["target"], "HTTPS target", "icon-globe")):
            c.circle(x, 475, 23, "#F1F6F3", "#D6E1D9")
            c.icon(icon, x - 11, 464, 22)
            c.txt(x, 522, name, "body mono", "middle")
            c.txt(x, 543, role, "tiny muted", "middle")
        c.add('</g>')
        return
    relay = link_stats("demo-link-a-c" if lan else "demo-link-wg")
    relay_metric = f'{relay["latency"]} ms · {rate_label(relay["rate"])} shared · {variation_label(relay["variation"])}'
    segments = (
        (134, 540, "WG · shared entry", "Entry check unknown" if lan or scene == "failed" else f'{PATH_CONTEXT["first_hop_ms"]} ms · available',
         "No matching first-hop observation" if lan or scene == "failed" else f'{context["device"]} → demo-control-a · transport RTT · {PATH_CONTEXT["first_hop_age"]}'),
        (540, 947, "WG · demo-link-a-c" if lan else "WG · demo-link-wg", relay_metric,
         f'Shared link only · {relay["age"]} · WG 5m TX rate; RTT variation is 15m P95 − P50'),
        (947, 1382, "LAN · mapped destination" if lan else "HTTPS · destination", "Target result unknown" if lan else "Segment timing unknown",
         "No matching business observation for this LAN target" if lan else "No separate exit-to-target timing; full HTTPS request shown below"),
    )
    for left, right, label, metric, title in segments:
        c.add('<g data-ui="path-segment">')
        c.add(f'<title>{escape(display_text("Previous route only; no current measurement" if historical else title))}</title>')
        c.add(f'<path d="M{left+29} 475H{right-31}" class="{"selected" if current else "dash"}"/>')
        c.txt((left + right)/2, 435, label, "tiny muted" if historical else "tiny blue", "middle")
        if not historical:
            c.txt((left + right)/2, 455, metric,
                  "small amber" if right == 1382 or (lan or scene == "failed") and left == 134 else "small blue", "middle")
        c.add('</g>')
    for x, name, role, icon, kind in (
        (134, context["name"], context["roles"], "icon-node" if context["roles"] == "access + forward" else "icon-phone", "device"),
        (540, "demo-control-a", "entry · control + forward", "icon-signed", "device"),
        (947, "demo-forward-c" if lan else "demo-egress-e", "fixed LAN gateway · forward" if lan else "final exit · internet_egress", "icon-node", "device"),
        (1382, context["target"], "LAN target · 192.0.2.42 behind gateway" if lan else "HTTPS target · one of this service's URLs", "icon-globe", "target"),
    ):
        c.add(f'<g data-ui="path-{kind}">')
        c.circle(x, 475, 23, "#F6F7F6" if historical else "#F1F6F3", "#D6E1D9")
        c.icon(icon, x - 11, 464, 22)
        c.txt(x, 522, name, "body mono muted" if historical else "body mono", "middle")
        c.txt(x, 543, role, "tiny muted", "middle")
        c.add('</g>')
    c.add('</g>')


def live_path_candidates(c: Canvas, scene: str, context: dict) -> int:
    if scene == "unassigned":
        c.txt(48, 744, "No authorized candidates", "section")
        c.txt(48, 768, "A policy for private-app is required to access this service.", "body muted")
        return 794
    top = report_table_header(c, 708, ((48, "Route"), (675, "Target result"), (1138, "Device selection")))
    candidates = (
        (PATH_CONTEXT["candidate"], "WG relay", "demo-phone-f → demo-control-a → demo-egress-e → media.example", f"Target succeeded · {PATH_BUSINESS_SAMPLES[-1][1]} ms", f'HTTPS 200 · {PATH_CONTEXT["business_age"]}'),
        ("demo-media-one-hop", "One hop · same final exit", "demo-phone-f → demo-egress-e → media.example", "Target unknown · entry unknown", "Entry report expired · details below"),
        ("demo-media-relay-hy2", "hy2 relay · same final exit", "demo-phone-f → demo-control-a → demo-egress-e → media.example", "Target unknown · hy2 unknown", "No current report for link-hy2"),
    )
    if scene in ("pending", "direct"):
        candidates = (("demo-media-direct", "Direct · no managed nodes", context["name"] + " → media.example", "Target unknown", "No report matching the new policy" if scene == "pending" else "No target result received"),)
    elif scene == "failed":
        candidates = tuple((identity, name, chain.replace("demo-phone-f", context["name"]), "Target failed · HTTPS 503" if index == 0 else "Target unknown",
                            "media.example/health · 10s ago" if index == 0 else "No matching target observation")
                           for index, (identity, name, chain, _, _) in enumerate(candidates))
    elif scene == "lan":
        candidates = (
            ("demo-office-relay-wg", "WG relay · fixed LAN gateway", "demo-laptop → demo-control-a → demo-forward-c → 198.51.100.42", "Target unknown", "Shared link available · target unmeasured"),
            ("demo-office-one-hop", "One hop · fixed LAN gateway", "demo-laptop → demo-forward-c → 198.51.100.42", "Target unknown · entry unknown", "No matching first-hop or target observation"),
        )
    for identity, name, chain, result, age in candidates:
        selected = scene in ("current", "failed", "direct") and identity == context["candidate"]
        if scene == "expired":
            result, age = "Target unknown", "No fresh target result for this route"
        c.add(f'<g data-ui="path-candidate" data-candidate="{identity}" data-selected="{str(selected).lower()}">')
        if selected:
            c.rect(25, top, 1536, TABLE_DETAIL_ROW_HEIGHT, "#EDF4FC", "none", 0)
            c.rect(25, top, 3, TABLE_DETAIL_ROW_HEIGHT, "#537FCC", "none", 0)
        c.txt(48, top + 22, name, "body")
        c.txt(48, top + 41, chain, "small muted")
        c.txt(675, top + 22, result, "body red" if selected and scene == "failed" else "body green" if selected and scene == "current" else "body amber")
        c.txt(675, top + 41, age, "small muted")
        c.txt(1138, top + 22, "Current" if selected else "Not selected" if scene in ("current", "failed", "direct") else "Unknown", "body blue" if selected else "body muted")
        caption = "Confirmed by device · " + context["selection_age"] if selected else "Reported by the device" if scene in ("current", "failed", "direct") else "Waiting for a fresh selection report"
        if scene == "current" and identity == "demo-media-relay-hy2":
            flow_link(c, 1138, top + 41, "Inspect link-hy2 →", "/topology?link=demo-link-hy2&device=demo-phone-f&service=demo-video&policy=demo-policy")
        else:
            c.txt(1138, top + 41, caption, "small muted")
        top += TABLE_DETAIL_ROW_HEIGHT
        c.line(24, top, 1562, top, kind="table-rule")
        c.add('</g>')
        if scene == "current" and identity == "demo-media-one-hop":
            c.add('<g data-ui="path-observation-detail" data-candidate="demo-media-one-hop">')
            c.rect(25, top, 1536, 68, "#FFFCF5", "none", 0)
            c.circle(50, top + 15, 4, "#D2A45B")
            c.txt(65, top + 20, "Expired entry report", "body amber")
            c.txt(65, top + 38, "Last successful entry check: 12m ago · android-phone → internet-exit.", "small")
            c.txt(65, top + 55, "No fresh check for this device and entry. Current reachability remains unknown.", "small muted")
            flow_link(c, 1540, top + 38, "View internet-exit resources →", "/devices/demo-egress-e?section=forwarding&fromDevice=demo-phone-f&service=demo-video&policy=demo-policy", anchor="end")
            top += 68
            c.line(24, top, 1562, top, kind="table-rule")
            c.add('</g>')
    c.txt(48, top + 24, "Only a fresh device report confirms the current route.", "small muted")
    return top + 44


def live_path_history(c: Canvas, scene: str, context: dict) -> int:
    if scene not in ("current", "expired"):
        c.txt(48, 744, "No matching target history in this view", "section")
        reason = {
            "failed": "No hourly history for workstation on this target yet. The latest request returned HTTP 503.",
            "direct": "The device reported its Direct selection, but no target samples have arrived.",
            "pending": "The new policy has no matching device selection or target samples yet.",
            "unassigned": "This device needs a policy for this service before it can report current target results.",
            "lan": "No observations for 198.51.100.42. Shared link measurements do not measure this LAN target.",
        }[scene]
        c.txt(48, 768, reason, "body muted")
        return 794
    c.txt(48, 744, "Previous WG route · 24h before last report" if scene == "expired" else "Last 24 hours · WG relay", "section")
    c.txt(1538, 744, context["device"] + " · " + context["probe"], "small mono muted", "end")
    c.line(24, 762, 1562, 762, kind="section-rule")
    c.line(417, 762, 417, 994, kind="panel-section")
    succeeded = sum(state == "available" for state, _ in PATH_BUSINESS_SAMPLES)
    failed = sum(state == "unavailable" for state, _ in PATH_BUSINESS_SAMPLES)
    missing = sum(state == "unknown" for state, _ in PATH_BUSINESS_SAMPLES)
    c.txt(48, 797, "Hours with a result", "column-label muted")
    c.txt(48, 832, f"{succeeded+failed} / 24", "metric")
    c.txt(48, 861, f"{succeeded} succeeded · {failed} failed", "body")
    c.txt(48, 884, f"{missing} hours unknown", "small muted")
    c.txt(48, 914, "This route · one sample per hour", "small muted")
    for x, label, fill in ((48, "Success", "#64B88E"), (162, "Failed", "#C87171"), (259, "Unknown", "#FAFBFA")):
        c.rect(x, 951, 7, 12, fill, "#BFC9C2" if label == "Unknown" else fill, 1)
        c.txt(x + 15, 962, label, "tiny muted")
    business_history_chart(c, 457, 820, 1083, 100, as_of="12m ago" if scene == "expired" else "now")
    c.line(24, 994, 1562, 994, kind="section-rule")
    c.txt(48, 1020, "Historical window ends at the last report, 12m ago. These samples do not establish current reachability." if scene == "expired" else "The last matching sample each hour shows the HTTPS result and full request time for success.", "small muted")
    return 1048


def path_workspace_filters(service: str) -> tuple[str, ...]:
    return ("all", "failed", "unknown", *(group for group in PATH_GROUPS if path_members(service, group))) if path_members(service) else ("all",)


def path_navigation_origins(scene: str) -> tuple[tuple[str, str], ...]:
    """Presentation-only return locations for rows that open this detail."""
    return tuple((key, group) for key, service, _ in PATH_SUMMARY_SERVICES
                 for group in path_workspace_filters(service)
                 if any(record["scene"] == scene for record in path_members(service, group)))


def path_detail_fragment(scene: str, tab: str, origin: tuple[str, str] | None = None) -> str:
    suffix = "-from-" + "-".join(origin) if origin else ""
    return f"paths-{scene}-{tab}{suffix}"


def live_path_view(scene: str) -> Canvas:
    c = Canvas("live-paths", "Path detail", "Device selection, target result and route evidence.",
               "network / paths", "live-paths", height=1072, show_status=False, heading_baselines=WORKSPACE_HEADING)
    c.role = "group"
    surface = len(c.parts)
    context = dict(PATH_CONTEXT)
    context.update(name=context["device"], roles="access")
    record = next((r for r in PATH_ASSIGNMENTS if r["scene"] == scene), None)
    if record:
        context.update({key: record[key] for key in ("device", "name", "service", "policy")})
    if scene in ("failed", "pending", "lan"):
        context["roles"] = "access + forward"
    if scene == "failed":
        context.update(selection_age="10s ago", business_age="10s ago")
    elif scene == "direct":
        context.update(candidate="demo-media-direct", selection_age="15s ago")
    if scene == "lan":
        context.update(device="demo-laptop", service="demo-office", policy="demo-lan-policy", target="198.51.100.42")
    elif scene == "pending":
        context["policy"] = "demo-direct-policy"
    elif scene == "unassigned":
        context.update(service="demo-private", policy="", target="private.example")
    device, service, policy = (context[key] for key in ("device", "service", "policy"))
    scope = f"device={device}&service={service}&policy={policy}"
    service_key = "office" if scene == "lan" else "private" if scene == "unassigned" else "media"
    origins = (None, *path_navigation_origins(scene))
    for origin in origins:
        key, group = origin or (service_key, "all")
        navigation = "-".join(origin) if origin else "default"
        c.add(f'<g class="path-origin-navigation path-origin-{navigation}" data-ui="path-return" data-service="{service}" data-filter="{group}">')
        target = "#paths-service-" + key + ("-" + group if group != "all" else "")
        flow_link(c, 1562, 142, "← " + context["service"] + " devices", f"/routing?service={service}&filter={group}", anchor="end", href=target)
        c.add('</g>')
    c.add(f'<g data-ui="path-context" data-scene="{scene}" data-device="{device}" data-service="{service}" data-policy="{policy}">')
    for x, label, value in ((48, "Device", context["name"]), (430, "Service", service)):
        c.txt(x, 225, label, "column-label muted")
        c.add(f'<g data-ui="path-{label.lower()}-context">')
        c.txt(x, 253, value, "section")
        c.add('</g>')
    for x in (406, 788, 1170):
        c.line(x, 200, x, 282, kind="panel-column")
    c.txt(812, 225, "Assigned policy", "column-label muted")
    if policy:
        policy_href = "06-policies-lan.svg" if scene == "lan" else "06-policies.svg" if scene in ("current", "expired") else ""
        flow_link(c, 812, 253, policy + " ↗", f"/policies/{policy}?{scope}", href=policy_href, style="section green")
    else:
        c.txt(812, 253, "None assigned", "body amber")
    c.txt(1194, 225, "Fixed LAN gateway" if scene == "lan" else "Policy reported by device", "column-label muted")
    if scene == "lan":
        c.txt(1194, 253, "demo-forward-c", "section")
    elif scene in ("current", "failed", "direct"):
        c.txt(1194, 253, policy, "section")
    elif scene == "unassigned":
        c.txt(1194, 253, "No service access", "body muted")
    else:
        c.txt(1194, 250, "Unknown", "body amber")
        c.txt(1194, 269, "Report expired" if scene == "expired" else "Awaiting policy confirmation", "small muted")
    c.line(24, 282, 1562, 282, kind="section-rule")
    c.add(f'<g data-ui="path-policy-summary" data-policy="{policy}">')
    c.txt(48, 310, "Not authorized" if scene == "unassigned" else "Access allowed", "body amber" if scene == "unassigned" else "body green")
    summary = {
        "unassigned": "Assign an access policy on this device to use private-app",
        "lan": "Entry and relay unrestricted",
        "pending": "Direct from this device",
        "direct": "Direct from this device",
    }.get(scene, "Fixed exit: internet-exit · entry and relay unrestricted")
    c.txt(171, 310, summary, "small muted")
    flow_link(c, 1538, 310, "Service details →", f"/services/{service}?{scope}", anchor="end", href="05-services-lan.svg" if scene == "lan" else "05-services.svg" if service == "demo-video" else "")
    c.add('</g>')

    title, status, tone, note = {
        "current": ("Current route", "Target succeeded · HTTPS 200 · media.example/health", "green", "Selected by android-phone · 8s ago"),
        "failed": ("Current route · target failed", "Target failed · HTTPS 503 · media.example/health", "red", "Selected by workstation · 10s ago"),
        "direct": ("Current route · target result unknown", "Direct selection confirmed · no business result for media.example/health", "amber", "Selected by new-phone · 15s ago"),
        "pending": ("Waiting for device confirmation", "Policy updated to direct-access · current route and target result unknown", "amber", "Policy assignment saved on control-a"),
        "expired": ("Current route unknown", "Device selection report expired · no fresh target result", "amber", "Last selection report · 12m ago"),
        "unassigned": ("No access policy for this service", "private-app is not assigned to android-phone", "amber", "Requested service is not authorized"),
        "lan": ("Current route unknown", "No device selection report · dashed path is an allowed candidate preview", "amber", "Specific target · 198.51.100.42"),
    }[scene]
    workspace_section(c, 24, 328, 1538, title, "icon-path", note)
    c.circle(53, 388, 4, {"green": "#2AA875", "amber": "#D2A45B", "red": "#C87171"}[tone])
    c.txt(67, 393, status, "body " + tone)
    if scene in ("current", "failed", "lan"):
        flow_link(c, 1538, 393, "Open topology →", "/topology?link=" + ("demo-link-a-c" if scene == "lan" else "demo-link-wg") + "&" + scope, anchor="end", href="03-topology.svg" if scene == "current" else "")
    elif scene in ("pending", "expired"):
        c.txt(1538, 393, "Previous route · media-access · not current", "small muted", "end")
    if scene == "unassigned":
        c.icon("icon-lock", 47, 456, 30)
        c.txt(102, 473, "Grant a policy for private-app on this device.", "section")
        flow_link(c, 102, 509, "Edit this device's policies", f"/devices/{device}?section=access&{scope}")
    else:
        live_path_diagram(c, scene, context)
    c.line(24, 567, 1562, 567, kind="section-rule")
    c.line(924, 567, 924, 650, kind="panel-column")
    c.txt(48, 594, "Target result" if scene in ("lan", "unassigned") else "End-to-end HTTPS", "column-label muted")
    c.txt(48, 625, f"{PATH_BUSINESS_SAMPLES[-1][1]} ms" if scene == "current" else "HTTPS 503" if scene == "failed" else "Not authorized" if scene == "unassigned" else "Unknown", "metric" if scene == "current" else "body red" if scene == "failed" else "body amber")
    c.txt(218, 594, context["probe"] if scene != "lan" and service == "demo-video" else context["target"], "body mono")
    c.txt(218, 622, f'Measured on {device} · {context["business_age"]}' if scene in ("current", "failed") else "No target observation received" if scene == "direct" else "No applicable HTTPS target or actual business sample" if scene == "lan" else "Earlier samples cannot confirm the current result", "small muted")
    c.txt(948, 594, "Device runtime", "column-label muted")
    c.txt(948, 625, "Unknown", "body amber")
    c.txt(1045, 625, "No fresh runtime report", "small muted")
    device_href = "02-nodes-detail.svg#detail-ssh-joined-overview" if scene in ("lan", "failed") else "02-nodes-detail.svg#detail-qr-joined-overview" if scene == "direct" else "02-nodes-detail.svg" if scene == "pending" else ""
    flow_link(c, 1538, 625, "View device →", f"/devices/{device}?section=overview&service={service}&policy={policy}", anchor="end", href=device_href)
    c.line(24, 650, 1562, 650)

    c.add(f'<g data-ui="path-tabs" data-scene="{scene}">')
    for origin in origins:
        navigation = "-".join(origin) if origin else "default"
        c.add(f'<g class="path-origin-navigation path-origin-{navigation}">')
        for x, key, label, width in ((48, "candidates", "Candidate routes", 154), (214, "history", "History", 78)):
            c.add(f'<a id="paths-{scene}-tab-{key}-{navigation}" class="path-tab path-tab-{key}" href="#{path_detail_fragment(scene, key, origin)}" data-ui="path-tab" data-tab="{key}">')
            c.rect(x, 667, width, LIST_CONTROL_HEIGHT, "transparent", "none", 0)
            c.txt(x + 8, 691, label, "body path-tab-label")
            c.add(f'<line class="path-tab-mark" x1="{x}" y1="706" x2="{x+width}" y2="706" stroke-width="2"/>')
            c.add('</a>')
        c.add('</g>')
    counts = {"current": 3, "failed": 3, "direct": 1, "expired": 3, "pending": 1, "lan": 2, "unassigned": 0}
    count = counts[scene]
    c.txt(1538, 691, f'{count} authorized candidate{"s" if count != 1 else ""}', "small muted path-panel-candidates", "end")
    c.add('</g>')
    bottom = 708
    for key, draw in (("candidates", live_path_candidates), ("history", live_path_history)):
        c.add(f'<g id="paths-{scene}-panel-{key}" class="path-panel path-panel-{key}" data-ui="path-panel" data-tab="{key}">')
        bottom = max(bottom, draw(c, scene, context))
        c.add('</g>')
    c.add('</g>')
    workspace_surface(c, 24, 200, 1538, bottom - 200, before=surface)
    return c


def path_device_rows(c: Canvas, members: tuple[dict, ...], y: int, *, origin: tuple[str, str]) -> int:
    top = y + TABLE_ROW_HEIGHT
    c.rect(WORKSPACE_MAIN_X + 1, y, WORKSPACE_MAIN_W - 2, TABLE_ROW_HEIGHT, "#F4F8F5", "none", 0)
    c.line(WORKSPACE_MAIN_X, y, WORKSPACE_RIGHT_EDGE, y, kind="table-rule")
    for x, heading in ((WORKSPACE_LEFT, "Device"), (616, "Policy"), (828, "Current route"), (1140, "Target result")):
        c.txt(x, y + 23, heading, "column-label muted")
    c.line(WORKSPACE_MAIN_X, top, WORKSPACE_RIGHT_EDGE, top, kind="table-rule")
    for record in members:
        device, service, policy = (record[key] for key in ("device", "service", "policy"))
        label = escape(display_text(record["name"] + " path details"))
        c.add(f'<a data-ui="path-device-row" data-device="{device}" data-service="{service}" data-policy="{policy}" data-scene="{record["scene"]}" href="#{path_detail_fragment(record["scene"], "candidates", origin)}" aria-label="{label}">')
        c.rect(WORKSPACE_MAIN_X + 1, top + 1, WORKSPACE_MAIN_W - 2, TABLE_DETAIL_ROW_HEIGHT - 2, "transparent", "none", 0)
        c.txt(WORKSPACE_LEFT, top + 33, record["name"], "body tab-current")
        c.txt(616, top + 33, policy, "body mono")
        group = record["group"] if record["selection"] == "fresh" else "unconfirmed"
        c.txt(828, top + 22, PATH_GROUPS[group]["label"], "body")
        c.txt(828, top + 41, "Waiting for new policy confirmation" if record["selection"] == "pending" else "No device selection report" if record["selection"] != "fresh" else PATH_GROUPS[group]["caption"], "small muted")
        tone = {"available": "green", "unavailable": "red", "unknown": "amber"}[record["target"]]
        result = {"available": "Succeeded", "unavailable": "Failed", "unknown": "Unknown"}[record["target"]]
        c.txt(1140, top + 22, result, "body " + tone)
        c.txt(1244, top + 22, record["age"], "small muted numeric")
        c.txt(1140, top + 41, record["reason"], "small muted")
        c.txt(WORKSPACE_RIGHT, top + 33, "›", "section green", "end")
        c.add('</a>')
        top += TABLE_DETAIL_ROW_HEIGHT
        c.line(WORKSPACE_MAIN_X, top, WORKSPACE_RIGHT_EDGE, top, kind="table-rule")
    return top


PATH_WORKSPACE_TOP = 200
PATH_SERVICE_ROW_TOP, PATH_SERVICE_ROW_HEIGHT = 308, 80
PATH_DEVICE_CONTROLS_Y = 279
PATH_DEVICE_TABLE_Y = PATH_DEVICE_CONTROLS_Y + LIST_CONTROL_HEIGHT + 16
PATH_WORKSPACE_BOTTOM = max(
    PATH_SERVICE_ROW_TOP + len(PATH_SUMMARY_SERVICES) * PATH_SERVICE_ROW_HEIGHT + 20,
    PATH_DEVICE_TABLE_Y + TABLE_ROW_HEIGHT
    + max(len(path_members(service)) for _, service, _ in PATH_SUMMARY_SERVICES) * TABLE_DETAIL_ROW_HEIGHT + 50,
)


def path_service_navigation(c: Canvas, selected: str) -> None:
    c.add('<g data-ui="path-services-list" role="navigation" aria-label="Services">')
    workspace_section(c, WORKSPACE_X, PATH_WORKSPACE_TOP, WORKSPACE_RAIL_W,
                      "Services", "icon-service", "Devices", first=True)
    search_control(c, 48, 258, 252, "Find a service", height=LIST_CONTROL_HEIGHT)
    row_start, row_height = PATH_SERVICE_ROW_TOP, PATH_SERVICE_ROW_HEIGHT
    for index, (key, service, _) in enumerate(PATH_SUMMARY_SERVICES):
        top = row_start + index * row_height
        members = path_members(service)
        c.add(f'<a data-ui="path-service-select" data-service="{service}" data-devices="{"unknown" if key == "work" else len(members)}" aria-current="{str(key == selected).lower()}" href="#paths-service-{key}">')
        c.rect(WORKSPACE_X + 1, top, WORKSPACE_RAIL_W - 2, row_height, SELECTED_BG if key == selected else "transparent", "none", 0)
        if key == selected:
            c.rect(WORKSPACE_X + 1, top, 3, row_height, ROUTE_BLUE, "none", 0)
        c.line(WORKSPACE_X, top, WORKSPACE_RAIL_EDGE, top)
        c.txt(48, top + 20, service, "body tab-current" if key == selected else "body")
        c.txt(300, top + 20, "Unknown" if key == "work" else str(len(members)), "small amber" if key == "work" else "body numeric", "end")
        c.txt(48, top + 36, "LAN via relay-west" if key == "office" else "Service suspended" if key == "work" else "Internet", "small muted")
        if members:
            failed = sum(r["target"] == "unavailable" for r in members)
            unknown = sum(r["target"] == "unknown" for r in members)
            routes = " · ".join(f"{len(path_members(service, group))} {label}" for group, label in (("wg", "WG"), ("direct", "Direct"), ("unconfirmed", "unconfirmed")) if path_members(service, group))
            c.txt(48, top + 52, routes, "small muted")
            if failed:
                c.txt(48, top + 68, f"{failed} failed", "small red")
            if unknown:
                c.txt(108 if failed else 48, top + 68, f"{unknown} unknown", "small amber")
            if not (failed or unknown):
                c.txt(48, top + 68, "Targets succeeded", "small green")
        else:
            c.txt(48, top + 52, "Conflicting changes" if key == "work" else "No devices assigned", "small amber" if key == "work" else "small muted")
        c.add('</a>')
    list_end = row_start + len(PATH_SUMMARY_SERVICES) * row_height
    c.line(WORKSPACE_X, list_end, WORKSPACE_RAIL_EDGE, list_end)
    c.add('</g>')


def live_paths_workspace(key: str, group: str = "all") -> Canvas:
    _, service, subtitle = next(row for row in PATH_SUMMARY_SERVICES if row[0] == key)
    all_members = path_members(service)
    members = path_members(service, group)
    c = Canvas("live-paths", "Live paths", "See the routes devices use and the latest target results.",
               "network / paths", "live-paths", height=PATH_WORKSPACE_BOTTOM + 24, show_status=False,
               heading_baselines=WORKSPACE_HEADING)
    c.role = "group"
    devices = {r["device"] for r in PATH_ASSIGNMENTS}
    c.txt(WORKSPACE_RIGHT_EDGE, 142, f'{len(PATH_SUMMARY_SERVICES)} services · {len(devices)} devices in active services · {len(PATH_ASSIGNMENTS)} access records', "small muted", "end")
    height = PATH_WORKSPACE_BOTTOM - PATH_WORKSPACE_TOP
    workspace_surface(c, WORKSPACE_X, PATH_WORKSPACE_TOP, WORKSPACE_RAIL_W, height, sidebar=True)
    workspace_surface(c, WORKSPACE_MAIN_X, PATH_WORKSPACE_TOP, WORKSPACE_MAIN_W, height)
    path_service_navigation(c, key)
    c.add(f'<g data-ui="path-devices-list" data-service="{service}" data-filter="{group}">')
    policies = {r["policy"] for r in all_members}
    note = ("Assignment count unknown" if key == "work" else
            f'{len(all_members)} assigned device{"s" if len(all_members) != 1 else ""} · {len(policies)} polic{"ies" if len(policies) != 1 else "y"}')
    workspace_section(c, WORKSPACE_MAIN_X, PATH_WORKSPACE_TOP, WORKSPACE_MAIN_W, service, "icon-service", note, first=True)
    if not all_members:
        c.txt(WORKSPACE_LEFT, 274, "Service suspended" if key == "work" else "No devices assigned", "section")
        c.txt(WORKSPACE_LEFT, 301, "Resolve the conflicting service changes to see current routes." if key == "work" else "Assign a policy for this service to see its devices and paths.", "body muted")
        flow_link(c, WORKSPACE_LEFT, 329, "Review configuration conflict" if key == "work" else "Manage service",
                  "/administration/configuration?target=demo-work" if key == "work" else "/services?service=demo-private",
                  href="09-administration-configuration.svg#compare" if key == "work" else "")
        c.add('</g>')
        return c
    c.txt(WORKSPACE_LEFT, 265, subtitle, "body muted")
    controls_y, search_width = PATH_DEVICE_CONTROLS_Y, 232
    search_control(c, WORKSPACE_LEFT, controls_y, search_width, "Find a device", height=LIST_CONTROL_HEIGHT)
    text_y = controls_y + LIST_CONTROL_HEIGHT // 2 + 5
    c.txt(WORKSPACE_RIGHT, text_y, f"Showing {len(members)} of {len(all_members)} devices", "small muted", "end")
    filters = ((62, "all", "All"), (80, "failed", "Failed"), (94, "unknown", "Unknown"),
               (164, "wg", "WG via internet-exit"), (80, "direct", "Direct"),
               (166, "unconfirmed", "No confirmed route"))
    x = WORKSPACE_LEFT + search_width + LIST_CONTROL_GAP
    for width, value, title in filters:
        filtered = path_members(service, value)
        if value in PATH_GROUPS and not filtered:
            continue
        fragment = f"paths-service-{key}" + ("-" + value if value != "all" else "")
        active = group == value
        c.add(f'<a data-ui="path-device-filter" data-filter="{value}" data-count="{len(filtered)}" aria-current="{str(active).lower()}" href="#{fragment}">')
        c.rect(x, controls_y, width, LIST_CONTROL_HEIGHT, SELECTED_BG if active else "#FFFFFF", "#B8CCED" if active else PANEL_BORDER, 5)
        c.txt(x + width // 2, text_y, f"{title} · {len(filtered)}", "small tab-current" if active else "small muted", "middle")
        c.add('</a>')
        x += width + LIST_CONTROL_GAP
    bottom = path_device_rows(c, members, PATH_DEVICE_TABLE_Y, origin=(key, group))
    if not members:
        c.txt(WORKSPACE_LEFT, bottom + 26, "No devices match this filter.", "body muted")
    else:
        c.txt(WORKSPACE_LEFT, bottom + 26, "Each result describes the measured target on that device’s reported route.", "small muted")
    c.add('</g>')
    c.add('<style>[data-ui="path-device-row"]:hover rect{fill:#F4F8F5}</style>')
    return c


# Two page levels: service navigation with its device list -> device path detail.
# Tabs and observation states stay inside their page, not separate output files.
LIVE_PATH_PROTOTYPES = {
    "04-live-paths": "paths-service-media",
    "04-live-paths-detail": "paths-current-candidates",
}


def live_path_targets() -> dict[str, tuple[str, str, str]]:
    # Fragment -> output file, drawing scene, detail tab. This is a drawing index.
    targets = {}
    for key, service, _ in PATH_SUMMARY_SERVICES:
        for group in path_workspace_filters(service):
            fragment = "paths-service-" + key + ("-" + group if group != "all" else "")
            targets[fragment] = ("04-live-paths", f"{key}-{group}", "")
    for scene in ("current", "failed", "direct", "pending", "expired", "unassigned", "lan"):
        for origin in (None, *path_navigation_origins(scene)):
            for tab in ("candidates", "history"):
                targets[path_detail_fragment(scene, tab, origin)] = ("04-live-paths-detail", scene, tab)
    return targets


def live_paths(page: str = "04-live-paths") -> Canvas:
    targets = live_path_targets()
    local = {fragment: (scene, tab) for fragment, (owner, scene, tab) in targets.items() if owner == page}
    default_scene, default_tab = local[LIVE_PATH_PROTOTYPES[page]]

    def draw(scene: str) -> Canvas:
        if "-" in scene:
            return live_paths_workspace(*scene.split("-", 1))
        return live_path_view(scene)

    def tab_style(scope: str, selected: str) -> list[str]:
        rules = []
        for tab in ("candidates", "history"):
            active = tab == selected
            rules.extend((
                f"{scope} .path-panel-{tab} {{ display:{'inline' if active else 'none'}; }}",
                f"{scope} .path-tab-{tab} .path-tab-label {{ fill:{'#248F64' if active else '#79837D'}; font-weight:{600 if active else 400}; }}",
                f"{scope} .path-tab-{tab} .path-tab-mark {{ stroke:{'#248F64' if active else 'transparent'}; }}",
            ))
        return rules

    c = draw(default_scene)
    c.name = page
    default_parts = c.layout_parts()
    c.parts = []
    c.body_start = None
    css = [
        ".path-scene { display:none; }",
        f"#paths-scene-{default_scene} {{ display:inline; }}",
        f"svg:has(.path-scene-target:target) #paths-scene-{default_scene} {{ display:none; }}",
        *tab_style("svg", default_tab or "candidates"),
        ".path-origin-navigation { display:none; } .path-origin-default { display:inline; }",
        "a:focus-visible { outline:2px solid #4D78D1; outline-offset:3px; }",
    ]
    for fragment, (scene, tab) in local.items():
        c.add(f'<g id="{fragment}" class="path-scene-target"/>')
        scope = f"svg:has(#{fragment}:target) #paths-scene-{scene}"
        css.append(f"{scope} {{ display:inline; }}")
        if tab:
            css.extend(tab_style(scope, tab))
        if "-from-" in fragment:
            origin = fragment.split("-from-", 1)[1]
            css.extend((f"{scope} .path-origin-default {{ display:none; }}",
                        f"{scope} .path-origin-{origin} {{ display:inline; }}"))
    for scene in dict.fromkeys(scene for scene, _ in local.values()):
        c.add(f'<g id="paths-scene-{scene}" class="path-scene">')
        c.parts.extend(default_parts if scene == default_scene else draw(scene).layout_parts())
        c.add('</g>')
    c.add('<style><![CDATA[' + "\n".join(css) + ']]></style>')

    def destination(match: re.Match) -> str:
        fragment = match[1]
        owner = targets[fragment][0]
        if owner == page:
            return f'href="#{fragment}"'
        suffix = "" if LIVE_PATH_PROTOTYPES[owner] == fragment else "#" + fragment
        return f'href="{owner}.svg{suffix}"'

    c.parts = [re.sub(r'href="#(paths-[^"]+)"', destination, part) for part in c.parts]
    return c


FLOW_LEFT, FLOW_RIGHT = 353, 1233
FLOW_X, FLOW_EDGE = FLOW_LEFT - 24, FLOW_RIGHT + 24
FLOW_WIDTH = FLOW_RIGHT - FLOW_LEFT
FLOW_TOP = 184
FLOW_BODY_OFFSET = 32


def flow_canvas(name: str, title: str, subtitle: str, section: str) -> Canvas:
    return Canvas(name, title, subtitle, section, "nodes", content_x=FLOW_X, show_status=False,
                  heading_baselines=(94, 134, 162), body_offset=FLOW_BODY_OFFSET)


def flow_surface(c: Canvas, bottom: int) -> None:
    workspace_surface(c, FLOW_X, FLOW_TOP, FLOW_EDGE - FLOW_X, bottom - FLOW_TOP, before=c.body_start)
    c.fit_height(bottom + 24)


def flow_section(c: Canvas, y: int, label: str, icon: str, note: str = "", *, tone: str = "muted") -> None:
    workspace_section(c, FLOW_X, y, FLOW_EDGE - FLOW_X, label, icon, note, tone=tone, first=y == FLOW_TOP)


def flow_input(c: Canvas, x: int, y: int, w: int, value: str, *, dropdown: bool = False, height: int = 42) -> None:
    c.add('<g data-ui="input">')
    c.rect(x, y, w, height, "#FFFFFF", "#D8E0DA", 5)
    c.txt(x + 14, y + height // 2 + 6, value, "body")
    if dropdown:
        c.icon("icon-chevron", x + w - 29, y + (height - 16) // 2)
    c.add('</g>')


def flow_link(c: Canvas, x: int, y: int, label: str, route: str, *, anchor: str = "start", href: str = "", style: str = "small green") -> None:
    tag = 'a' if href else 'g'
    destination = f' href="{escape(href)}"' if href else ''
    c.add(f'<{tag} data-ui="navigation" data-route="{escape(route)}"{destination}>')
    c.txt(x, y, label, style, anchor)
    c.add(f'</{tag}>')


def join_scope(c: Canvas, method: str, state: str) -> None:
    scene = JOIN_SCENES[method]
    delivery = "script" if method == "control" else method
    c.add(f'<g data-ui="join-context" data-device="{scene["device"]}" data-invite="{scene["invite"]}" data-method="{delivery}" data-state="{state}">')


def invited_policies(c: Canvas, y: int, method: str, note: str, *, tone: str = "muted") -> int:
    policy_ids = JOIN_SCENES[method]["policies"]
    flow_section(c, y, "Invited access policies", "icon-signed", note, tone=tone)
    if not policy_ids:
        c.txt(FLOW_LEFT, y + 76, "No access policies in this invitation", "body")
        return y + 102
    top = y + 84
    for x, label in ((FLOW_LEFT, "Policy"), (821, "Service")):
        c.txt(x, y + 68, label, "column-label muted")
    for policy in policy_ids:
        service = POLICY_FIXTURES[policy]["service"]
        c.add(f'<g data-ui="invited-policy" data-policy="{policy}" data-service="{service}" aria-readonly="true">')
        c.line(FLOW_X, top, FLOW_EDGE, top, kind="table-rule")
        c.txt(FLOW_LEFT, top + 37, policy, "body mono")
        c.txt(821, top + 26, service, "body mono")
        c.txt(821, top + 47, SERVICE_FIXTURES[service]["target"], "small mono muted")
        c.add('</g>')
        top += 64
    return top


def flow_actions(c: Canvas, y: int, primary: str, *, x: int = 353, w: int = 880,
                 secondary: str = "Cancel", meta: str = "", primary_w: int = 218,
                 destructive: bool = False, in_surface: bool = False, href: str = "", padding: int = 22) -> None:
    c.add('<g data-ui="form-actions">')
    if in_surface:
        c.line(FLOW_X, y, FLOW_EDGE, y, kind="section-rule")
    else:
        c.line(x, y, x + w, y)
    label_y = y + padding + 27
    if meta:
        c.txt(x, label_y, meta, "small muted")
    if secondary:
        c.txt(x + w - primary_w - 28, label_y, secondary, "body muted", "end")
    fill = "#B44B45" if destructive else ACTION_GREEN
    if href:
        c.add(f'<a href="{escape(href)}" aria-label="{escape(primary)}">')
    c.rect(x + w - primary_w, y + padding, primary_w, 42, fill, fill, 6)
    c.txt(x + w - primary_w // 2, label_y, primary, "body white", "middle")
    if href:
        c.add('</a>')
    c.add('</g>')


def tag_selector(c: Canvas, x: int, y: int, w: int, items: tuple[tuple[str, str], ...], *, field: str,
                 placeholder: str, multiple: bool = True, chevron: bool = True) -> int:
    """Searchable selection with stable chip identities."""
    positions = []
    tx, ty = x + 10, y + 9
    for identity, label in items:
        tw = math.ceil(len(display_text(label)) * 6.7) + 36
        if tx + tw > x + w - 29:
            tx, ty = x + 10, ty + 35
        positions.append((identity, label, tx, ty, tw))
        tx += tw + 7
    search_w = math.ceil(len(placeholder) * 6.3) + 12
    if tx + search_w > x + w - 29:
        tx, ty = x + 10, ty + 35
    height = ty - y + 35
    c.add(f'<g data-ui="tag-selector" data-field="{field}" aria-multiselectable="{str(multiple).lower()}">')
    c.rect(x, y, w, height, "#FFFFFF", "#D8E0DA", 5)
    for identity, label, px, py, pw in positions:
        c.add(f'<g data-ui="selected-tag" data-value="{identity}">')
        c.rect(px, py, pw, 26, "#EEF3F0", "none", 4)
        c.txt(px + 9, py + 17, label, "small")
        c.add(f'<g data-ui="remove-tag" data-value="{identity}">')
        c.txt(px + pw - 12, py + 17, "×", "body muted", "middle")
        c.add('</g></g>')
    c.txt(tx + 3, ty + 18, placeholder, "small muted")
    if chevron:
        c.icon("icon-chevron", x + w - 24, y + 15)
    c.add('</g>')
    return height


def policy_picker(c: Canvas, y: int, policy_ids: tuple[str, ...], *, device: str, band: bool = False) -> int:
    """Draw the granted PolicyIDs with their derived service and rule summaries."""
    c.add(f'<g data-ui="policy-picker" data-device="{device}" data-submit-scope="policy-ids">')
    if band:
        flow_section(c, y, "Access policies", "icon-signed")
        heading_y, field_y = y + 27, y + 58
        help_text = "The device chooses one granted policy per enabled service."
    else:
        c.txt(353, y, "Access policies", "section")
        heading_y, field_y = y, y + 19
        help_text = "Authorize available policies. The client chooses one for each service."
    flow_link(c, 1233, heading_y, "+ New policy", f"/policies?new=1&return_device={device}", anchor="end")
    tags = tuple((policy, policy + " · " + POLICY_FIXTURES[policy]["service"]) for policy in policy_ids)
    height = tag_selector(c, 353, field_y, 880, tags, field="policy-ids", placeholder="Find a policy…")
    c.txt(353, field_y + height + 26, help_text, "small muted")
    top = field_y + height + 53
    for policy in policy_ids:
        value = POLICY_FIXTURES[policy]
        service = value["service"]
        c.add(f'<g data-ui="selected-policy-summary" data-policy="{policy}" data-service="{service}" aria-readonly="true">')
        c.line(353, top, 1233, top)
        c.txt(353, top + 31, policy, "body mono")
        c.txt(629, top + 31, service + " · " + ("Shared LAN" if service == "demo-office" else "Internet"), "body")
        flow_link(c, 1233, top + 31, "View rules →", f"/policies/{policy}", anchor="end")
        c.txt(353, top + 59, value["summary"], "small muted")
        c.txt(353, top + 85, SERVICE_FIXTURES[service]["target"], "small mono muted")
        c.add('</g>')
        top += 111
    if not policy_ids:
        c.txt(353, top + 24, "Join only · no service access", "body muted")
        top += 60
    c.add('</g>')
    return top


INTENT_TOP = 246


def intent_section(c: Canvas, y: int, label: str, icon: str, note: str = "", *, tone: str = "muted") -> None:
    workspace_section(c, WORKSPACE_MAIN_X, y, WORKSPACE_MAIN_W, label, icon, note,
                      tone=tone, first=y == INTENT_TOP)


def catalog_rail(c: Canvas, title: str, search: str, entries: tuple[tuple[str, str, str], ...],
                 *, selected: str, footer: tuple[str, str, str], service_filter: bool = False) -> None:
    left, right = WORKSPACE_X + 24, WORKSPACE_RAIL_EDGE - 24
    search_y = INTENT_TOP + 58
    filter_y = search_y + LIST_CONTROL_HEIGHT + LIST_CONTROL_GAP
    row_start = (filter_y if service_filter else search_y) + LIST_CONTROL_HEIGHT + 16
    row_height = 64
    list_end = row_start + len(entries) * row_height
    c.add('<g data-ui="catalog-list">')
    workspace_surface(c, WORKSPACE_X, INTENT_TOP, WORKSPACE_RAIL_W, list_end - INTENT_TOP + 44, sidebar=True)
    workspace_section(c, WORKSPACE_X, INTENT_TOP, WORKSPACE_RAIL_W, title, "icon-service", str(len(entries)), first=True)
    search_control(c, left, search_y, right - left, search, height=LIST_CONTROL_HEIGHT)
    if service_filter:
        flow_input(c, left, filter_y, right - left, "All services", dropdown=True, height=LIST_CONTROL_HEIGHT)
    destinations = {
        "demo-video": "05-services.svg", "demo-office": "05-services-lan.svg",
        "demo-work": "09-administration-configuration.svg#compare",
        "demo-policy": "06-policies.svg", "demo-lan-policy": "06-policies-lan.svg",
    }
    for index, (name, detail, state) in enumerate(entries):
        top = row_start + index * row_height
        active = name == selected
        destination = destinations.get(name)
        if destination:
            c.add(f'<a href="{destination}" data-ui="catalog-navigation" aria-current="{"page" if active else "false"}">')
        c.add(f'<g data-ui="catalog-item" data-object="{name}" aria-selected="{str(active).lower()}">')
        if active or destination:
            c.rect(WORKSPACE_X + 1, top, WORKSPACE_RAIL_W - 2, row_height,
                   SELECTED_BG if active else "transparent", "none", 0)
        if active:
            c.rect(WORKSPACE_X + 1, top, 3, row_height, ROUTE_BLUE, "none", 0)
        c.line(WORKSPACE_X, top, WORKSPACE_RAIL_EDGE, top)
        c.txt(left, top + 20, name, "body tab-current" if active else "body")
        c.txt(left, top + 36, detail, "small muted")
        c.txt(left, top + 52, state, "small amber" if "Suspended" in state else "small muted")
        c.add('</g>')
        if destination:
            c.add('</a>')
    c.line(WORKSPACE_X, list_end, WORKSPACE_RAIL_EDGE, list_end)
    label, route, href = footer
    flow_link(c, left, list_end + 27, label, route, href=href)
    c.add('</g>')


def service_range_editor(c: Canvas, y: int) -> int:
    left, right = WORKSPACE_LEFT, WORKSPACE_RIGHT
    c.add('<g id="traffic-range" data-ui="service-range">')
    intent_section(c, y, "Traffic rules", "icon-path")
    flow_link(c, right - 124, y + 27, "Review preset update", "/services#traffic-range", anchor="end")
    flow_link(c, right, y + 27, "Export rules", "/services#traffic-range", anchor="end")
    c.txt(left, y + 65, "Source", "small muted")
    c.txt(left + 52, y + 65, "MetaCubeX demo-release", "body")
    controls_y = y + 79
    search_width, kind_width = 324, 142
    search_control(c, left, controls_y, search_width, "Find a domain or address", height=LIST_CONTROL_HEIGHT)
    kind_x = left + search_width + LIST_CONTROL_GAP
    flow_input(c, kind_x, controls_y, kind_width, "All types", dropdown=True, height=LIST_CONTROL_HEIGHT)
    flow_input(c, kind_x + kind_width + LIST_CONTROL_GAP, controls_y, 150, "All sources",
               dropdown=True, height=LIST_CONTROL_HEIGHT)
    type_x, source_x = left + 482, left + 730
    for column, label in ((left, "Rule"), (type_x, "Type"), (source_x, "Source")):
        c.txt(column, y + 141, label, "column-label muted")
    c.txt(right, y + 141, "Action", "column-label muted", "end")
    top = y + 154
    for rule, kind, source in (
        ("+.cdn.media.example", "Domain suffix", "Preset"),
        ("api.media.example:443", "Exact endpoint", "Manual"),
    ):
        c.line(WORKSPACE_MAIN_X, top, WORKSPACE_RIGHT_EDGE, top, kind="table-rule")
        c.txt(left, top + 23, rule, "body mono")
        c.txt(type_x, top + 23, kind, "small")
        c.txt(source_x, top + 23, source, "small muted")
        c.txt(right, top + 23, "Remove", "small muted", "end")
        top += TABLE_ROW_HEIGHT
    c.line(WORKSPACE_MAIN_X, top, WORKSPACE_RIGHT_EDGE, top, kind="table-rule")
    c.txt(left, top + 26, "+ Add rule", "small green")
    c.txt(right, top + 26, "1–2 of 2", "small muted numeric", "end")
    c.line(left, top + 43, right, top + 43)
    c.txt(left, top + 69, "› Look up a device target", "body")
    c.add('</g>')
    return top + 91


def services(*, lan: bool = False) -> Canvas:
    name = "Office network" if lan else "Media traffic"
    service = "demo-office" if lan else "demo-video"
    c = Canvas("services-lan" if lan else "services", "Services", "Manage traffic ranges, shared LANs and probe URLs.",
               "access configuration", "services", show_status=False, heading_baselines=WORKSPACE_HEADING)
    intent_tabs(c, "Services")
    c.button(1438, 114, 124, "+ Add service", True, height=40)
    catalog_rail(c, "Service directory", "Name or probe URL", (
        ("demo-video", "Internet range, 2 domain rules", "1 device, 2 policies"),
        ("demo-work", "Internet range", "Suspended, review conflict"),
        ("demo-private", "Internet range, private.example", "No device assignments"),
        ("demo-default", "Default Internet", "Fallback when enabled on a device"),
        ("demo-office", "Shared LAN, relay-west", "198.51.100.0/24, 1 policy"),
    ), selected=service, footer=("Manage policies", "/policies", "06-policies.svg"))
    left, right = WORKSPACE_LEFT, WORKSPACE_RIGHT
    width = right - left
    surface = len(c.parts)
    c.add(f'<g data-ui="service-editor" data-service="{service}">')
    intent_section(c, INTENT_TOP, name, "icon-service")
    c.txt(right, INTENT_TOP + 27, "Service ID   " + service, "small mono muted", "end", literal=True)
    if lan:
        c.add('<g data-ui="lan-service-detail" data-service="demo-office" data-gateway="demo-forward-c">')
        c.txt(left, 322, "Address mapping", "section")
        flow_link(c, right, 322, "Related DNS record", "/services?tab=dns", anchor="end", href="05-services-dns.svg")
        c.txt(left, 347, "Virtual prefix used by devices", "small muted")
        c.txt(754, 347, "Local prefix behind the gateway", "small muted")
        c.txt(1134, 347, "Fixed gateway", "small muted")
        c.txt(left, 369, "198.51.100.0/24", "section mono")
        c.add('<path d="M600 363H720" class="selected"/>')
        c.txt(754, 369, "192.0.2.0/24", "section mono")
        flow_link(c, 1134, 369, "demo-forward-c", "/devices/demo-forward-c", href="02-nodes-detail.svg#detail-forwarding")
        c.add('</g>')
    else:
        c.add('<g data-ui="service-range-summary">')
        c.txt(left, 322, "Traffic range", "section")
        c.add('<a href="#traffic-range" aria-label="View traffic rules">')
        c.button(right - 106, 300, 106, "View rules", height=LIST_CONTROL_HEIGHT)
        c.add('</a>')
        for x, label, value in (
            (left, "Effective rules", "2 domain · 0 IPv4 · 0 IPv6"),
            (754, "Preset source", "MetaCubeX demo-release"),
            (1134, "Manual changes", "1 addition"),
        ):
            c.txt(x, 347, label, "small muted")
            c.txt(x, 369, value, "body")
        c.add('</g>')

    intent_section(c, 392, "Service settings", "icon-service")
    c.txt(left, 458, "Display name", "column-label")
    flow_input(c, left, 470, 400, name)
    c.add('<g data-ui="service-probe-urls">')
    c.txt(824, 458, "Probe URLs (optional)", "column-label")
    c.rect(824, 470, right - 824, 60, "#FFFFFF", "#D8E0DA", 5)
    c.txt(838, 495, "https://service.example/health" if lan else "https://media.example/health",
          "body mono muted" if lan else "body mono")
    c.txt(824, 551, "One HTTPS URL per line. View probe results in Live paths.", "small muted")
    c.add('</g>')
    c.add('<g data-ui="service-change-impact">')
    save_y = 570
    flow_link(c, left + 216, save_y + 43, "View references", "#service-references", href="#service-references")
    flow_actions(c, save_y, "Save service", x=left, w=width, secondary="Discard", primary_w=132,
                 meta="0 devices and 0 active invitations" if lan else "1 device and 0 active invitations", padding=16)
    c.add('</g>')

    related_y = save_y + 74
    if not lan:
        related_y = service_range_editor(c, related_y)

    c.add(f'<g id="service-references" data-ui="service-policies" data-service="{service}">')
    intent_section(c, related_y, "Related policies", "icon-signed")
    flow_link(c, right, related_y + 27, "+ New policy", f"/policies?new=1&service={service}", anchor="end",
              href="06-policies-new.svg#new-policy-office" if lan else "06-policies-new.svg#new-policy-media")
    for x, label in ((left, "Policy"), (left + 482, "Routing rule")):
        c.txt(x, related_y + 64, label, "column-label muted")
    c.txt(right, related_y + 64, "Devices", "column-label muted", "end")
    rows = (("demo-lan-policy", "Fixed LAN gateway", "0", "06-policies-lan.svg"),) if lan else (
        ("demo-policy", "Fixed exit: internet-exit", "1", "06-policies.svg"),
        ("demo-direct-policy", "Fixed exit: Direct", "0", ""),
    )
    top = related_y + 77
    for policy, rule, usage, target in rows:
        c.add(f'<g data-ui="service-policy" data-policy="{policy}" data-service="{service}">')
        c.line(WORKSPACE_MAIN_X, top, WORKSPACE_RIGHT_EDGE, top, kind="table-rule")
        flow_link(c, left, top + 23, policy, f"/policies?policy={policy}", href=target)
        c.txt(left + 482, top + 23, rule, "body muted")
        c.txt(right, top + 23, usage, "body numeric", "end")
        c.add('</g>')
        top += TABLE_ROW_HEIGHT
    c.add('</g>')
    c.line(WORKSPACE_MAIN_X, top, WORKSPACE_RIGHT_EDGE, top, kind="panel-section")
    c.txt(left, top + 32, "Delete service", "body red")
    c.txt(left + 132, top + 32, "Withdraws access through this service’s policies.", "small muted")
    c.add('</g>')
    bottom = top + 56
    workspace_surface(c, WORKSPACE_MAIN_X, INTENT_TOP, WORKSPACE_MAIN_W, bottom - INTENT_TOP, before=surface)
    c.fit_height(bottom + 24)
    return c


def services_dns() -> Canvas:
    c = Canvas("services-dns", "Private DNS", "Manage exact private names and their IPv4 or IPv6 addresses.",
               "access configuration", "services", show_status=False, heading_baselines=WORKSPACE_HEADING)
    intent_tabs(c, "Private DNS")
    c.button(1438, 114, 124, "+ Add record", True, height=40)
    x, right_edge = WORKSPACE_X, WORKSPACE_RIGHT_EDGE
    left, right = x + 24, WORKSPACE_RIGHT
    width = right_edge - x
    address_x, source_x = 548, 1050
    surface = len(c.parts)
    workspace_section(c, x, INTENT_TOP, width, "Private names", "icon-globe", "3 names · 5 answers", first=True)
    search_y = INTENT_TOP + 58
    search_control(c, left, search_y, 380, "Search name or address", height=LIST_CONTROL_HEIGHT)
    c.txt(right, search_y + 23, "1 system name · 2 custom records", "small muted", "end")
    header_y = search_y + LIST_CONTROL_HEIGHT + 16
    c.rect(x + 1, header_y, width - 2, TABLE_ROW_HEIGHT, "#F4F8F5", "none", 0)
    c.line(x, header_y, right_edge, header_y, kind="table-rule")
    for column, label in ((left, "Name"), (address_x, "Addresses"), (source_x, "Source")):
        c.txt(column, header_y + 23, label, "column-label muted")
    c.txt(right, header_y + 23, "Action", "column-label muted", "end")
    row = header_y + TABLE_ROW_HEIGHT
    c.line(x, row, right_edge, row, kind="table-rule")

    c.add('<g data-ui="reserved-dns-record" data-name="control.loom" aria-readonly="true">')
    c.icon("icon-lock", left, row + 8)
    c.txt(left + 24, row + 22, "control.loom", "body mono")
    c.txt(left, row + 41, "Serving private Web entries", "small muted")
    for y, address, node in ((row + 22, "192.0.2.10", "demo-control-a"), (row + 41, "192.0.2.11", "demo-control-b")):
        c.txt(address_x, y, address, "body mono")
        c.txt(795, y, node, "small muted")
    c.txt(source_x, row + 22, "System generated", "body")
    c.txt(source_x, row + 41, "Reserved, read only", "small muted")
    flow_link(c, right, row + 33, "View Web entries", "/ssot?section=certificates", anchor="end", href="09-administration-certificates.svg")
    c.add('</g>')
    row += TABLE_DETAIL_ROW_HEIGHT
    c.line(x, row, right_edge, row, kind="table-rule")

    c.add('<g data-ui="dns-custom-record" data-name="demo-printer.loom" data-service="demo-office">')
    c.txt(left, row + 22, "demo-printer.loom", "body mono")
    c.txt(left, row + 41, "LAN service: office-network", "small muted")
    c.txt(address_x, row + 33, "198.51.100.42", "body mono")
    c.txt(source_x, row + 22, "Custom record", "body")
    c.txt(source_x, row + 41, "1 IPv4", "small muted")
    c.txt(right, row + 22, "Edit", "small green", "end")
    flow_link(c, right, row + 41, "View LAN service", "/services?service=demo-office", anchor="end", href="05-services-lan.svg")
    c.add('</g>')
    row += TABLE_DETAIL_ROW_HEIGHT

    c.add('<g data-ui="dns-custom-record" data-name="demo-app.loom" aria-selected="true">')
    c.rect(x + 1, row, width - 2, TABLE_DETAIL_ROW_HEIGHT, SELECTED_BG, "none", 0)
    c.rect(x + 1, row, 3, TABLE_DETAIL_ROW_HEIGHT, ROUTE_BLUE, "none", 0)
    c.line(x, row, right_edge, row, kind="table-rule")
    c.txt(left, row + 22, "demo-app.loom", "body mono")
    c.txt(left, row + 41, "Independent record", "small muted")
    c.txt(address_x, row + 22, "192.0.2.42", "body mono")
    c.txt(address_x, row + 41, "2001:db8::42", "body mono")
    c.txt(source_x, row + 22, "Custom record", "body")
    c.txt(source_x, row + 41, "1 IPv4 + 1 IPv6", "small muted")
    c.txt(right, row + 33, "Hide editor ⌃", "small green", "end")
    c.add('</g>')

    c.add('<g data-ui="dns-record-editor" data-name="demo-app.loom">')
    edit_y = row + TABLE_DETAIL_ROW_HEIGHT
    workspace_section(c, x, edit_y, width, "Edit custom record", "icon-service", "Unsaved draft", tone="amber")
    c.txt(left, edit_y + 66, "Exact .loom name", "column-label")
    flow_input(c, left, edit_y + 78, 440, "demo-app.loom")
    c.txt(left, edit_y + 137, "Related LAN service", "column-label")
    flow_input(c, left, edit_y + 149, 440, "Independent record", dropdown=True)
    c.txt(address_x, edit_y + 66, "IPv4 and IPv6 addresses", "column-label")
    c.add('<g data-ui="dns-addresses" data-values="192.0.2.42 2001:db8::42">')
    c.rect(address_x, edit_y + 78, 640, 113, "#FFFFFF", "#D8E0DA", 5)
    c.txt(address_x + 14, edit_y + 104, "192.0.2.42", "body mono")
    c.txt(address_x + 14, edit_y + 125, "2001:db8::42", "body mono")
    c.add('</g>')
    c.txt(address_x, edit_y + 212, "Enter one address per line.", "small muted")
    save_y = edit_y + 230
    flow_actions(c, save_y, "Save record", x=left, w=right - left, primary_w=128, secondary="Discard", padding=16)
    observation_y = save_y + 74
    workspace_section(c, x, observation_y, width, "Resolution observation", "icon-events", "Saved record")
    c.txt(left, observation_y + 68, "Unknown", "body amber")
    c.txt(left + 104, observation_y + 68, "No current DNS measurement for app.loom.", "small muted")
    c.line(x, observation_y + 90, right_edge, observation_y + 90, kind="panel-section")
    c.txt(left, observation_y + 121, "Delete custom record", "body red")
    c.add('</g>')
    bottom = observation_y + 145
    workspace_surface(c, x, INTENT_TOP, width, bottom - INTENT_TOP, before=surface)
    c.fit_height(bottom + 24)
    return c


def node_lan_mapping() -> Canvas:
    gateway = "demo-forward-c"
    c = flow_canvas("node-lan-mapping", "Create shared LAN service",
                    f"Choose which network to share through {gateway}.", f"devices / {gateway} / shared lan")
    flow_section(c, FLOW_TOP, "Gateway and local network", "icon-topology", "Draft · no access granted", tone="amber")
    c.txt(FLOW_LEFT, 256, "Service name", "body")
    flow_input(c, FLOW_LEFT, 268, 424, "Office network")
    c.txt(809, 256, "Fixed gateway", "small muted")
    c.txt(809, 295, gateway, "body mono")
    c.txt(FLOW_LEFT, 346, "Reported local IPv4 prefix", "body")
    flow_input(c, FLOW_LEFT, 358, 424, "192.0.2.0/24", dropdown=True)
    c.txt(809, 384, "From the gateway's authenticated LAN report.", "small muted")

    flow_section(c, 426, "Address mapping", "icon-path", "Virtual prefix assigned automatically")
    for x, label, prefix, address in (
        (FLOW_LEFT, "Virtual prefix", "198.51.100.0/24", "198.51.100.42"),
        (809, "Local prefix", "192.0.2.0/24", "192.0.2.42"),
    ):
        c.txt(x, 499, label, "small muted")
        c.txt(x, 524, prefix, "section mono")
        c.txt(x, 571, address, "body mono")
    c.txt(FLOW_LEFT, 550, "Example access address", "small muted")
    c.txt(809, 550, "LAN destination", "small muted")
    c.add('<path d="M606 565H777" class="selected"/>')
    c.txt(FLOW_LEFT, 610, "Host bits stay the same. LAN hosts may reply to admitted connections only.", "small muted")
    c.txt(FLOW_LEFT, 635, "A conflict suspends the mapping. Review it if up to three signed reallocations leave a conflict.", "small muted")

    flow_section(c, 661, "Grant access after creation", "icon-signed")
    c.txt(FLOW_LEFT, 737, "Create a policy for this LAN service, then grant it to the devices that need access.", "body")
    flow_actions(c, 765, "Create LAN service", in_surface=True)
    flow_surface(c, 853)
    return c


REPORT_LEFT, REPORT_RIGHT = WORKSPACE_X + 24, WORKSPACE_RIGHT_EDGE - 24
REPORT_WIDTH = WORKSPACE_RIGHT_EDGE - WORKSPACE_X


def report_section(c: Canvas, y: int, title: str, icon: str, note: str = "", *, first: bool = True) -> None:
    workspace_section(c, WORKSPACE_X, y, REPORT_WIDTH, title, icon, note, first=first)


def report_table_header(c: Canvas, y: int, columns: tuple[tuple[int, str], ...], *,
                        x: int = WORKSPACE_X, edge: int = WORKSPACE_RIGHT_EDGE) -> int:
    c.rect(x + 1, y, edge - x - 2, TABLE_ROW_HEIGHT, "#F4F8F5", "none", 0)
    c.line(x, y, edge, y, kind="table-rule")
    for column, label in columns:
        c.txt(column, y + 23, label, "column-label muted")
    c.line(x, y + TABLE_ROW_HEIGHT, edge, y + TABLE_ROW_HEIGHT, kind="table-rule")
    return y + TABLE_ROW_HEIGHT


PreviewMenu = tuple[str, int, int, int, tuple[str, ...]]


def preview_select(c: Canvas, menus: list[PreviewMenu], key: str, x: int, y: int, width: int,
                   options: tuple[str, ...]) -> None:
    menus.append((key, x, y + LIST_CONTROL_HEIGHT + 8, width, options))
    flow_input(c, x, y, width, options[0], dropdown=True, height=LIST_CONTROL_HEIGHT)
    label = escape(display_text(options[0]))
    for action, expanded, href in (("open", "false", key), ("close", "true", "menus-closed")):
        c.add(f'<a id="{key}-{action}" href="#{href}" data-ui="preview-menu-trigger" '
              f'aria-label="{action.capitalize()} {label} options" aria-expanded="{expanded}" '
              f'aria-haspopup="listbox" aria-controls="{key}-options">')
        c.rect(x + 1, y + 1, width - 2, LIST_CONTROL_HEIGHT - 2, "transparent", "none", 5)
        c.add('</a>')


def preview_menus(c: Canvas, menus: list[PreviewMenu]) -> None:
    """Paint read-only menu examples above the finished page in SVG order."""
    c.add('<g id="menus-closed" display="none"/>')
    css = [
        '[id$="-close"][data-ui="preview-menu-trigger"], .preview-menu { display:none; }',
        '.preview-menu > rect:first-child { filter:drop-shadow(0 6px 10px #172d2524); }',
    ]
    for key, x, y, width, options in menus:
        scope = f'svg:has(#{key}:target)'
        css.append(f'{scope} #{key}-open {{ display:none; }}')
        css.append(f'{scope} #{key}-close, {scope} #{key}-options {{ display:inline; }}')
        c.add(f'<g id="{key}" class="preview-menu-target" display="none"/>')
        c.add(f'<g id="{key}-options" class="preview-menu" data-ui="preview-menu" role="listbox" aria-label="{escape(display_text(options[0]))}">')
        c.rect(x, y, width, 8 + len(options) * TABLE_ROW_HEIGHT, "#FFFFFF", "#CAD5CE", 5)
        for index, label in enumerate(options):
            top = y + 4 + index * TABLE_ROW_HEIGHT
            c.add(f'<g role="option" aria-selected="{str(index == 0).lower()}">')
            if index == 0:
                c.rect(x + 4, top, width - 8, TABLE_ROW_HEIGHT, "#F0F7F3", "none", 3)
                c.txt(x + width - 13, top + 23, "✓", "small green", "end")
            c.txt(x + 14, top + 23, label, "small")
            c.add('</g>')
        c.add('</g>')
    c.add('<style><![CDATA[' + "\n".join(css) + ']]></style>')


def release_tabs(c: Canvas, selected: str) -> None:
    c.line(24, 221, 1562, 221)
    x = 24
    for label, target, width in (
        ("Linux", "07-releases-linux.svg", 82), ("Android", "07-releases-android.svg", 94),
        ("Windows", "07-releases-windows.svg", 104), ("Device versions", "07-releases-deployments.svg", 152),
    ):
        active = label == selected
        c.add(f'<a href="{target}" aria-current="{"page" if active else "false"}">')
        c.rect(x, 182, width, 39, "transparent", "none", 0)
        c.txt(x + 14, 208, label, "body tab-current" if active else "body muted")
        if active:
            c.line(x, 221, x + width, 221, cls="intent-selected")
        c.add('</a>')
        x += width + 8
    c.add(f'<style>.intent-selected{{stroke:{ACTION_GREEN};stroke-width:2}}</style>')


# Exact-file fixtures shared by the platform and per-device readback drawings.
RELEASE_FILES = {
    "linux": (("demo-linux-agent", "demo-1.2.0", "sha256:6b…", "Node package"), ("demo-linux-cli", "demo-1.2.0", "sha256:2d…", "Generic public"), ("demo-linux-ui", "demo-1.2.0", "sha256:4a…", "Generic public")),
    "android": (("demo-android-app", "demo-1.2.0", "sha256:a3…", "Enrolled device"), ("demo-android-apk", "demo-1.2.0", "sha256:9c…", "Generic public"), ("demo-android-symbols", "demo-1.2.0", "sha256:0f…", "Restricted")),
    "windows": (("demo-windows-app", "demo-1.2.0", "sha256:88…", "Enrolled device"), ("demo-windows-installer", "demo-1.2.0", "sha256:53…", "Generic public"), ("demo-windows-portable", "demo-1.2.0", "sha256:71…", "Generic public")),
}


def release_catalog_context(c: Canvas, y: int) -> None:
    c.add('<style>.release-digest{font-size:11px;font-weight:400;fill:#79837d;user-select:text}.release-catalog-digest{font-size:10px}</style>')
    c.txt(REPORT_LEFT, y, "Catalog demo-42", "body")
    c.add(f'<text class="ui small green" x="156" y="{y}">Publisher signature verified<tspan dx="12" class="mono release-digest release-catalog-digest">sha256:7e…</tspan></text>')


def deployments() -> Canvas:
    c = Canvas("deployments", "Device versions", "Compare each device’s assigned and reported software.",
               "releases / device versions", "deployments", show_status=False, heading_baselines=WORKSPACE_HEADING)
    c.role = "group"
    release_tabs(c, "Device versions")
    menus: list[PreviewMenu] = []
    surface = len(c.parts)
    report_section(c, 246, "Software by device", "icon-node", "5 devices")
    release_catalog_context(c, 315)
    for x, value, tone in ((1162, "1 matching", "green"), (1302, "1 different", "amber"), (1418, "3 unknown", "amber")):
        c.txt(x, 315, value, "small numeric " + tone)
    search_y = 332
    search_control(c, REPORT_LEFT, search_y, 336, "Search device or component", height=LIST_CONTROL_HEIGHT)
    preview_select(c, menus, "version-results", 396, search_y, 152, ("All results", "Matching", "Different", "Unknown"))
    preview_select(c, menus, "version-platforms", 560, search_y, 152, ("All platforms", "Linux", "Android", "Windows"))
    flow_link(c, REPORT_RIGHT, search_y + 23, "Linux packages", "/releases?platform=linux",
              anchor="end", href="07-releases-linux.svg")
    top = report_table_header(c, search_y + LIST_CONTROL_HEIGHT + 16, (
        (REPORT_LEFT, "Device and component"), (470, "Assigned file"), (743, "Reported file"), (1045, "Result"),
    ))
    rows = (
        ("demo-forward-c", "linux", "sha256:6b…", "Matching", "Recent report · exact file matches", "green"),
        ("demo-phone-f", "android", "unknown", "Unknown", "No recent device report", "amber"),
        ("demo-egress-e", "linux", "sha256:51…", "Different", "Recent report · file does not match", "amber"),
        ("demo-control-a", "linux", "unknown", "Unknown", "Report does not identify the file", "amber"),
        ("demo-forward-b", "linux", "unknown", "Unknown", "Last report is too old", "amber"),
    )
    for device, platform, reported, state, evidence, tone in rows:
        component, _, desired, _ = RELEASE_FILES[platform][0]
        selected = device == "demo-egress-e"
        c.add(f'<g data-ui="deployment-row" data-device="{device}" data-result="{state.lower()}">')
        if selected:
            c.rect(25, top, 1536, TABLE_DETAIL_ROW_HEIGHT, SELECTED_BG, "none", 0)
            c.rect(25, top, 3, TABLE_DETAIL_ROW_HEIGHT, ROUTE_BLUE, "none", 0)
        c.txt(REPORT_LEFT, top + 22, device, "body mono")
        c.txt(REPORT_LEFT, top + 41, f"{platform.title()} · {component}", "small muted")
        c.txt(470, top + 33, desired, "mono release-digest")
        c.txt(743, top + 33, reported, "body amber" if reported == "unknown" else "mono release-digest")
        c.txt(1045, top + 22, {"Matching": "Matches target", "Different": "Differs from target", "Unknown": "Unknown"}[state], "body " + tone)
        c.txt(1045, top + 41, evidence, "small muted")
        c.txt(REPORT_RIGHT, top + 33, "⌃" if selected else "›", "body muted", "end")
        top += TABLE_DETAIL_ROW_HEIGHT
        c.line(24, top, 1562, top, kind="table-rule")
        if selected:
            c.add('<g data-ui="deployment-detail">')
            c.rect(25, top, 1536, 92, "#FFFCF6", "none", 0)
            c.txt(66, top + 24, "Reported software differs from the target", "body amber")
            c.txt(66, top + 45, "internet-exit reports a different Linux agent file. Cause and delivery status are unknown.", "small muted")
            c.txt(66, top + 71, "View device report", "small green")
            flow_link(c, 246, top + 71, "View target package", "/releases?platform=linux", href="07-releases-linux.svg")
            c.txt(REPORT_RIGHT, top + 71, "Hide details ⌃", "small green", "end")
            c.add('</g>')
            top += 92
            c.line(24, top, 1562, top, kind="table-rule")
        c.add('</g>')
    c.txt(REPORT_LEFT, top + 27, "A match requires a recent report of the exact file for the same component and platform.", "small muted")
    bottom = top + 48
    workspace_surface(c, WORKSPACE_X, 246, REPORT_WIDTH, bottom - 246, before=surface)
    preview_menus(c, menus)
    c.fit_height(bottom + 24)
    return c


EVENT_TYPES = (
    ("change", "Changes", "#5D89C5"),
    ("membership", "Membership", "#9176BC"),
    ("report", "Device reports", "#59AA88"),
    ("conflict", "Conflicts", "#CE7272"),
    ("expiry", "Observation expiry", "#D0A353"),
)
EVENT_AS_OF = datetime(2030, 1, 1, 10, 50, tzinfo=timezone.utc)


def event_drawing_records(as_of: datetime) -> tuple[dict, ...]:
    """Fixed synthetic history; timestamps and types feed both the chart and list."""
    start = as_of - timedelta(hours=72)
    records = []
    # Earlier illustration records stop before the original six latest events.
    for index in range(426):
        busy = 48 <= index % 144 < 90
        counts = (
            int(index % 11 == 1) + int(busy and index % 5 == 0),
            int(index % 83 == 12),
            (2, 1, 0, 3, 1, 2, 0, 1, 2, 1, 3, 0)[index % 12] + (2 if busy else 0),
            int(index in (24, 25, 26, 162, 163, 164, 320, 321)),
            int(index % 29 == 9),
        )
        ordinal = 0
        for (kind, _, _), count in zip(EVENT_TYPES, counts):
            for _ in range(count):
                ordinal += 1
                records.append({"id": f"demo-event-{index:03d}-{ordinal}", "kind": kind,
                                "received": start + timedelta(minutes=index * 10, seconds=ordinal * 47)})
    entries = (
        ("10:42:17", "change", "demo-phone-f · service access updated", "Material accepted · demo-control-a · demo-video → demo-policy", "Local only", "Peer receipt not confirmed", "amber"),
        ("10:40:05", "membership", "demo-control-b · member certificate verified", "Member change · old-member majority", "Effective", "Member chain updated", "green"),
        ("10:35:11", "report", "demo-phone-f · demo-video HTTPS probe", "Signed device report · demo-phone-f · media.example/health", "Available", "Reported HTTPS success", "green"),
        ("10:24:46", "conflict", "demo-work · incompatible service updates", "Conflict detected · demo-control-a · 2 verified facts", "Suspended", "Service projection paused", "amber"),
        ("10:10:20", "expiry", "demo-work · previous observation expired", "Observation expired · demo-phone-f · previous scope", "Unknown", "No current observation at that time", "amber"),
        ("09:55:02", "report", "demo-forward-c · runtime report", "Signed device report · demo-forward-c · then-current View", "Running", "Process and ACL reported", "green"),
    )
    for index, (stamp, kind, *display) in enumerate(entries):
        hour, minute, second = map(int, stamp.split(":"))
        records.append({"id": f"demo-event-latest-{index}", "kind": kind, "display": display,
                        "received": as_of.replace(hour=hour, minute=minute, second=second)})
    return tuple(sorted(records, key=lambda record: (record["received"], record["id"])))


def event_volume_chart(c: Canvas, records: tuple[dict, ...], as_of: datetime, top: int) -> int:
    start = as_of - timedelta(hours=72)
    bins = [[0] * len(EVENT_TYPES) for _ in range(432)]
    type_index = {kind: index for index, (kind, _, _) in enumerate(EVENT_TYPES)}
    for record in records:
        if start <= record["received"] < as_of:
            index = int((record["received"] - start).total_seconds()) // 600
            bins[index][type_index[record["kind"]]] += 1
    totals = [sum(bucket[index] for bucket in bins) for index in range(len(EVENT_TYPES))]
    limit = max(4, math.ceil(max(map(sum, bins)) / 4) * 4)
    c.add(f'<g data-ui="event-histogram" data-window-hours="72" data-bucket-minutes="10" data-bucket-count="432" data-total="{sum(totals)}" data-window-start="{start.isoformat()}" data-window-end="{as_of.isoformat()}" data-coverage="complete">')
    surface = len(c.parts)
    report_section(c, top, "Events over time", "icon-events", f"{sum(totals):,} events · last 72 hours")
    for x, (kind, label, color), total in zip((48, 236, 440, 676, 879), EVENT_TYPES, totals):
        c.add(f'<g data-ui="event-legend" data-kind="{kind}" data-count="{total}">')
        c.rect(x, top + 57, 10, 10, color, "none", 2)
        c.txt(x + 19, top + 67, f"{label} · {total:,}", "small")
        c.add('</g>')
    x, y, width, height = 72, top + 112, 1466, 144
    c.txt(x, y - 15, "Events / 10 min", "tiny muted")
    for step in range(5):
        value = limit * step // 4
        yy = y + height - height * value / limit
        c.line(x, yy, x + width, yy)
        c.txt(x - 13, yy + 4, str(value), "tiny muted", "end")
    pitch = width / len(bins)
    c.add('<style>.event-bin-hit:hover { fill:#427994; fill-opacity:.12; } .event-bin-hit { cursor:crosshair; }</style>')
    for index, counts in enumerate(bins):
        bucket_start = start + timedelta(minutes=index * 10)
        bucket_end = bucket_start + timedelta(minutes=10)
        xx = x + index * pitch + .35
        c.add(f'<g data-ui="event-bucket" data-index="{index}" data-start="{bucket_start.isoformat()}" data-end="{bucket_end.isoformat()}" data-total="{sum(counts)}">')
        bottom = y + height
        for (kind, _, color), count in zip(EVENT_TYPES, counts):
            if not count:
                continue
            bar_height = height * count / limit
            bottom -= bar_height
            c.add(f'<rect data-ui="event-stack" data-kind="{kind}" data-count="{count}" x="{xx:.2f}" y="{bottom:.2f}" width="{pitch-.7:.2f}" height="{bar_height:.2f}" fill="{color}"/>')
        tooltip = (bucket_start.strftime("%Y-%m-%d %H:%M") + "–" + bucket_end.strftime("%Y-%m-%d %H:%M UTC") +
                   f" · {sum(counts)} events\n" + "\n".join(f"{label}: {count}" for (_, label, _), count in zip(EVENT_TYPES, counts)))
        c.add(f'<rect class="event-bin-hit" x="{x + index * pitch:.2f}" y="{y}" width="{pitch:.2f}" height="{height}" fill="transparent"><title>{escape(tooltip)}</title></rect>')
        c.add('</g>')
    axis = y + height
    for index in range(7):
        tick = start + timedelta(hours=index * 12)
        xx = x + width * index / 6
        anchor = "start" if index == 0 else "end" if index == 6 else "middle"
        c.txt(xx, axis + 21, tick.strftime("%Y-%m-%d"), "tiny muted", anchor)
        c.txt(xx, axis + 37, tick.strftime("%H:%M"), "tiny muted", anchor)
    c.txt(REPORT_LEFT, axis + 61, "UTC · received by demo-control-a · full window covered · hover a bar for counts", "small muted")
    chart_bottom = axis + 80
    workspace_surface(c, WORKSPACE_X, top, REPORT_WIDTH, chart_bottom - top, before=surface)
    c.add('</g>')
    return chart_bottom


def events() -> Canvas:
    records = event_drawing_records(EVENT_AS_OF)
    latest = tuple(reversed(records[-6:]))
    colors = {kind: color for kind, _, color in EVENT_TYPES}
    c = Canvas("events", "Events", "History received by demo-control-a",
               "operations / history", "events", show_status=False, heading_baselines=WORKSPACE_HEADING)
    c.role = "group"
    c.button(1414, 114, 148, "Export filtered", height=40)
    c.txt(1562, 170, EVENT_AS_OF.strftime("As of %Y-%m-%d %H:%M UTC"), "small muted numeric", "end")
    c.add('<g data-ui="event-filters" data-window-hours="72" data-bucket-minutes="10">')
    controls_y, search_width = 201, 392
    search_control(c, 24, controls_y, search_width, "Search events, devices or objects", height=LIST_CONTROL_HEIGHT)
    menus: list[PreviewMenu] = []
    x = 24 + search_width + LIST_CONTROL_GAP
    for key, width, options in (
        ("event-types", 190, ("All event types", *(label for _, label, _ in EVENT_TYPES))),
        ("event-sources", 182, ("All sources", "demo-control-a", "demo-control-b", "demo-phone-f", "demo-forward-c")),
        ("event-objects", 172, ("All objects", "demo-work", "demo-video", "demo-phone-f")),
        ("event-window", 164, ("Last 72 hours", "Custom UTC range")),
        ("event-buckets", 158, ("10 min buckets", "30 min buckets", "60 min buckets")),
    ):
        preview_select(c, menus, key, x, controls_y, width, options)
        x += width + LIST_CONTROL_GAP
    c.button(x, controls_y, 120, "Apply filters", True, height=LIST_CONTROL_HEIGHT)
    c.button(x + 120 + LIST_CONTROL_GAP, controls_y, 76, "Clear", height=LIST_CONTROL_HEIGHT)
    c.add('</g>')
    history_y = event_volume_chart(c, records, EVENT_AS_OF, controls_y + LIST_CONTROL_HEIGHT + 16) + 16
    c.add(f'<g data-ui="event-feed" data-scroll="page" data-loaded="{len(latest)}" data-total="{len(records)}">')
    surface = len(c.parts)
    report_section(c, history_y, "Local history", "icon-events", "Newest receipt first")
    top = report_table_header(c, history_y + 42, (
        (REPORT_LEFT, "Received (UTC)"), (256, "Event and source"), (1090, "Result at receipt"),
    ))
    for index, record in enumerate(latest):
        subject, source, effect, detail, tone = record["display"]
        stamp = record["received"].strftime("%H:%M:%S")
        selected = index == 3
        c.add(f'<g data-ui="event-row" data-event="{record["id"]}" data-kind="{record["kind"]}" data-received="{record["received"].isoformat()}">')
        if selected:
            c.rect(25, top, 1536, TABLE_DETAIL_ROW_HEIGHT, SELECTED_BG, "none", 0)
            c.rect(25, top, 3, TABLE_DETAIL_ROW_HEIGHT, ROUTE_BLUE, "none", 0)
        c.txt(REPORT_LEFT, top + 22, stamp, "body mono")
        c.txt(REPORT_LEFT, top + 41, record["received"].strftime("%Y-%m-%d"), "small muted")
        c.circle(240, top + 17, 4, colors[record["kind"]])
        c.txt(256, top + 22, subject, "body")
        c.txt(256, top + 41, source, "small muted")
        c.txt(1090, top + 22, effect, "body " + tone)
        c.txt(1090, top + 41, detail, "small muted")
        c.txt(REPORT_RIGHT, top + 33, "⌃" if selected else "›", "body muted", "end")
        top += TABLE_DETAIL_ROW_HEIGHT
        c.line(24, top, 1562, top, kind="table-rule")
        if selected:
            c.add('<g data-ui="event-detail">')
            c.rect(25, top, 1536, 97, "#FFFCF6", "none", 0)
            c.txt(66, top + 23, "What happened at 10:24:46", "body amber")
            c.txt(66, top + 45, "Two incompatible service changes paused the projection of work-apps.", "body")
            c.txt(66, top + 69, "Open current state to review the conflicting facts and the latest result.", "small muted")
            c.add('<a href="09-administration-configuration.svg#compare" data-ui="configuration-conflict-link">')
            c.txt(958, top + 69, "Inspect current conflict", "small green")
            c.add('</a>')
            c.txt(REPORT_RIGHT, top + 69, "Hide details ⌃", "small green", "end")
            c.add('</g>')
            top += 97
            c.line(24, top, 1562, top, kind="table-rule")
        c.add('</g>')
    c.txt(REPORT_LEFT, top + 26, "History records verified changes and authenticated reports at their time of receipt.", "small muted")
    c.line(24, top + 42, 1562, top + 42, kind="table-rule")
    c.txt(REPORT_LEFT, top + 68, f"{len(latest)} of {len(records):,} events loaded", "small muted")
    c.add('<g data-ui="event-load-more" data-trigger="scroll" data-state="loading" role="status" aria-live="polite">')
    c.circle(1365, top + 63, 7, "none", "#D8E0DA")
    c.add(f'<path d="M1365 {top+56}a7 7 0 0 1 7 7" fill="none" stroke="#248F64" stroke-width="2" stroke-linecap="round"/>')
    c.txt(1382, top + 68, "Loading earlier events…", "small muted")
    c.add('</g></g>')
    bottom = top + 88
    workspace_surface(c, WORKSPACE_X, history_y, REPORT_WIDTH, bottom - history_y, before=surface)
    preview_menus(c, menus)
    c.fit_height(bottom + 24)
    return c


def add_device(method: str = "ssh") -> Canvas:
    scene = JOIN_SCENES[method]
    name = "add-device" if method == "ssh" else "add-device-" + method
    roles, policy_ids = scene["roles"], scene["policies"]
    action = {"ssh": "Install via SSH", "script": "Generate install script", "qr": "Generate QR code"}[method]
    pure_access = set(roles) == {"access"}
    allowed_methods = ("qr",) if pure_access else ("ssh", "script")
    if method not in allowed_methods:
        raise ValueError("delivery must follow the selected roles")

    left, right, width = FLOW_LEFT, FLOW_RIGHT, FLOW_WIDTH
    next_section = {"ssh": 870, "script": 548, "qr": 534}[method]
    c = flow_canvas(name, "Add device", "Choose roles, then set up how the device joins.", "devices / add")
    c.role = "group"
    c.add(f'<g data-ui="join-draft" data-name="{scene["name"]}" data-method="{method}">')
    flow_section(c, FLOW_TOP, "Device and roles", "icon-node", "Draft · no invitation issued")
    c.txt(left, 256, "Device name", "body")
    flow_input(c, left, 268, 544, scene["name"])
    c.txt(left, 343, "Roles", "body")
    c.txt(right, 343, "Select one or more", "small muted", "end")
    for index, (role, label, description) in enumerate((
        ("access", "Access", "Use network services"),
        ("forward", "Forward", "Relay traffic"),
        ("internet_egress", "Internet egress", "Provide internet access"),
        ("control", "Control", "Coordinate this network"),
    )):
        x = left + index * (width // 4)
        selected = role in roles
        c.add(f'<g data-ui="role-choice" data-role="{role}" aria-checked="{str(selected).lower()}" aria-disabled="false">')
        c.rect(x, 356, 18, 18, ACTION_GREEN if selected else "#FFFFFF", ACTION_GREEN if selected else "#BCC8C0", 3)
        if selected:
            c.txt(x + 9, 370, "✓", "small white", "middle")
        c.txt(x + 28, 370, label, "body")
        c.txt(x + 28, 392, description, "small muted")
        c.add('</g>')

    flow_section(c, 416, "Installation", "icon-terminal", "QR · access only" if pure_access else "")
    if pure_access:
        c.add('<g data-ui="delivery-choice" data-method="qr" aria-checked="true">')
        c.icon("icon-qr", left, 483, 20)
        c.txt(left + 31, 499, "QR invitation", "body")
        c.txt(left + 164, 499, "Scan or import the invitation in Loom on the device you are adding.", "small muted")
        c.add('</g>')
    else:
        c.rect(left, 480, 320, 40, "#EFF3F0", "none", 6)
        for index, key in enumerate(allowed_methods):
            x = left + index * 160
            selected = key == method
            c.add(f'<g data-ui="delivery-choice" data-method="{key}" aria-checked="{str(selected).lower()}">')
            if selected:
                c.rect(x + 3, 483, 154, 34, "#FFFFFF", "#CFDBD3", 4)
            c.icon("icon-terminal" if key == "ssh" else "icon-code", x + 30, 492, 16, "nav-active" if selected else "nav-icon")
            c.txt(x + 58, 505, "SSH" if key == "ssh" else "sh script", "body" if selected else "body muted")
            c.add('</g>')
        help_text = ("Check the connection before installing Loom over SSH."
                     if method == "ssh" else "Generate an install command to run on the target device.")
        c.txt(left + 344, 505, help_text, "small muted")

    if method == "ssh":
        flow_section(c, 544, "SSH connection", "icon-lock", "From control-a")
        for x, w, label, value in (
            (left, 360, "IP address", SSH_TARGET[0]),
            (729, 100, "Port", SSH_TARGET[1]),
            (845, 192, "SSH user", SSH_TARGET[2]),
        ):
            c.txt(x, 614, label, "body")
            flow_input(c, x, 626, w, value)
        c.add('<g data-ui="check-target">')
        c.button(right - 180, 626, 180, "Check connection", height=42)
        c.add('</g>')
        c.add('<g data-ui="ssh-install-key">')
        c.txt(left, 707, "Control SSH public key", "body")
        c.button(right - 152, 684, 152, "Copy public key", height=30)
        c.rect(left, 720, width, 42, "#F4F7F5", PANEL_BORDER, 5)
        c.txt(left + 14, 747, "ssh-ed25519 demo-installation-public-key", "body mono")
        c.txt(left, 785, "Add this key to the target user's authorized_keys.", "small muted")
        c.txt(right, 785, "SHA256:demo-install-key", "small mono muted", "end")
        c.add('</g>')
        c.add('<g data-ui="ssh-target-readback">')
        c.rect(left, 806, width, 42, "#ECF7F0", "none", 5)
        c.circle(left + 20, 827, 7, ACTION_GREEN)
        c.txt(left + 20, 831, "✓", "micro white", "middle")
        c.txt(left + 36, 832, "Linux / amd64 · Roles supported · No existing Loom identity found", "small green")
        c.txt(right - 16, 832, "Target checked", "small green", "end")
        c.add('</g>')

    settings_y = next_section
    if "access" in roles:
        settings_y = policy_picker(c, next_section, policy_ids, device=scene["device"], band=True)

    c.add('<g data-ui="invitation-settings" aria-expanded="false">')
    c.line(FLOW_X, settings_y, FLOW_EDGE, settings_y, kind="section-rule")
    c.txt(left, settings_y + 32, "›", "section muted")
    c.txt(left + 25, settings_y + 31, "Invitation settings", "body")
    c.txt(right, settings_y + 31, "24 hours · demo-control-a", "small muted", "end")
    c.add('</g>')
    actions_y = settings_y + 50
    c.add('<g data-ui="form-actions">')
    c.line(FLOW_X, actions_y, FLOW_EDGE, actions_y, kind="section-rule")
    count = len(policy_ids)
    services = len({POLICY_FIXTURES[policy]["service"] for policy in policy_ids})
    scope = (f"{count} {'policy' if count == 1 else 'policies'} · {services} {'service' if services == 1 else 'services'}"
             if count else "No access policies")
    c.txt(left, actions_y + 49, f"{len(roles)} role" + ("s" if len(roles) != 1 else "") + " · " + scope, "small muted")
    c.txt(right - 246, actions_y + 49, "Cancel", "body muted", "end")
    c.add(f'<a href="{JOIN_FILES[method]}" data-ui="submit-add" data-submit-scope="policy-ids" data-next-route="/devices/invites/{scene["invite"]}" aria-label="{action}">')
    c.rect(right - 218, actions_y + 22, 218, 42, ACTION_GREEN, ACTION_GREEN, 6)
    c.txt(right - 109, actions_y + 49, action, "body white", "middle")
    c.add('</a></g></g>')
    flow_surface(c, actions_y + 88)
    return c


def release_platform(platform: str) -> Canvas:
    title = platform.title()
    examples = RELEASE_FILES[platform]
    c = Canvas(f"releases-{platform}", f"{title} releases", "Download installation files and check device application.",
               "releases", f"releases-{platform}", show_status=False, heading_baselines=WORKSPACE_HEADING)
    c.role = "group"
    release_tabs(c, title)
    file_surface = len(c.parts)
    report_section(c, 246, f"{title} files", "icon-release", f"{len(examples)} verified files")
    release_catalog_context(c, 315)
    top = report_table_header(c, 332, ((REPORT_LEFT, "File and version"), (555, "Distribution"),
                                       (886, "Verification"), (1252, "Actions")))
    download_width, copy_width = 170, 104
    copy_x = REPORT_RIGHT - copy_width
    download_x = copy_x - LIST_CONTROL_GAP - download_width
    for index, (component, version, digest, audience) in enumerate(examples):
        selected = index == 0
        c.add(f'<g data-ui="release-file" data-component="{component}" aria-selected="{str(selected).lower()}">')
        if selected:
            c.rect(25, top, 1536, TABLE_DETAIL_ROW_HEIGHT, SELECTED_BG, "none", 0)
            c.rect(25, top, 3, TABLE_DETAIL_ROW_HEIGHT, ROUTE_BLUE, "none", 0)
        c.txt(REPORT_LEFT, top + 22, component, "body mono")
        c.add(f'<text class="ui small mono muted" x="{REPORT_LEFT}" y="{top + 41}">{escape(display_text(f"{version} · {title} · "))}<tspan class="release-digest">{escape(digest)}</tspan></text>')
        c.txt(504, top + 33, "Hide details ⌃" if selected else "Details ⌄", "small green", "end")
        c.txt(555, top + 22, audience, "body")
        c.txt(555, top + 41, "Public distribution permitted" if audience == "Generic public" else "Authenticated distribution only", "small muted")
        c.circle(890, top + 17, 4, "#2AA875")
        c.txt(904, top + 22, "Verified file", "body green")
        c.txt(886, top + 41, "Catalog signature + exact bytes", "small muted")
        download_label = {"demo-linux-agent": "Download package", "demo-android-apk": "Download APK",
                          "demo-windows-installer": "Download installer", "demo-windows-portable": "Download portable"}.get(component, "Download")
        actions = (("download", download_x, download_width, download_label, True),
                   ("copy-link", copy_x, copy_width, "Copy link", False))
        for kind, x, width, label, primary in actions:
            c.add(f'<g data-ui="release-{kind}" data-component="{component}" data-source="verified-release-file" data-auth-required="{str(audience != "Generic public").lower()}">')
            c.button(x, top + 10, width, label, primary, height=LIST_CONTROL_HEIGHT)
            c.add('</g>')
        top += TABLE_DETAIL_ROW_HEIGHT
        c.line(24, top, 1562, top, kind="table-rule")
        if selected:
            c.add('<g data-ui="release-file-detail">')
            c.rect(25, top, 1536, 84, "#F7F9FC", "none", 0)
            c.txt(66, top + 22, "File trust", "column-label muted")
            c.txt(808, top + 22, "Minimum compatible version", "column-label muted")
            c.txt(66, top + 44, "Publisher key pinned by protected installation", "body")
            c.txt(808, top + 44, "Not declared for this component", "body muted")
            c.txt(66, top + 65, "Immutable file · bytes match the signed digest above", "small muted")
            c.add('</g>')
            top += 84
            c.line(24, top, 1562, top, kind="table-rule")
        c.add('</g>')
    c.txt(REPORT_LEFT, top + 27, "Public distribution requires a signed public audience. Other downloads require authentication.", "small muted")
    file_bottom = top + 46
    workspace_surface(c, WORKSPACE_X, 246, REPORT_WIDTH, file_bottom - 246, before=file_surface)

    application_y = file_bottom + 16
    application_surface = len(c.parts)
    report_section(c, application_y, "Device application", "icon-node", f"Selected file · {examples[0][0]} / {title}")
    if platform == "windows":
        c.add('<g data-ui="no-deployment-target">')
        c.icon("icon-node", REPORT_LEFT, application_y + 66, 24)
        c.txt(88, application_y + 83, "No enrolled Windows target", "section")
        c.txt(88, application_y + 110, "Enroll a Windows device to compare its software with this release.", "small muted")
        flow_link(c, REPORT_RIGHT, application_y + 83, "View devices", "/devices", anchor="end", href="02-nodes.svg")
        c.add('</g>')
        bottom = application_y + 134
    else:
        options = {"linux": ("demo-forward-c", "demo-control-a", "demo-forward-b", "demo-egress-e"), "android": ("demo-phone-f",)}[platform]
        target = options[0]
        matching = platform == "linux"
        controls_y = application_y + 58
        menus: list[PreviewMenu] = []
        c.txt(REPORT_LEFT, controls_y + 23, "Device", "column-label")
        preview_select(c, menus, "application-device", 110, controls_y, 300, options)
        flow_link(c, REPORT_RIGHT, controls_y + 23, "View device versions", "/deployments",
                  anchor="end", href="07-releases-deployments.svg")
        c.line(24, application_y + 108, 1562, application_y + 108, kind="table-rule")
        for x, label in ((REPORT_LEFT, "Desired file"), (555, "Reported applied"), (1054, "Comparison")):
            c.txt(x, application_y + 133, label, "column-label muted")
        c.txt(REPORT_LEFT, application_y + 158, examples[0][2], "mono release-digest")
        c.txt(REPORT_LEFT, application_y + 179, "Signed intent · selected component and platform", "small muted")
        c.txt(555, application_y + 158, examples[0][2] if matching else "Unknown", "mono release-digest" if matching else "section amber")
        c.txt(555, application_y + 179, "Fresh device report · scope matches" if matching else "No fresh report for this component and platform", "small muted")
        c.txt(1054, application_y + 158, "Matching" if matching else "Unknown", "section green" if matching else "section amber")
        c.txt(1054, application_y + 179, "Exact desired file is reported applied" if matching else "Application is not confirmed", "small muted")
        c.line(24, application_y + 198, 1562, application_y + 198, kind="table-rule")
        c.txt(REPORT_LEFT, application_y + 225, "Application is based on the selected device’s report.", "small muted")
        flow_link(c, REPORT_RIGHT, application_y + 225, "View device", f"/devices/{target}",
                  anchor="end", href="02-nodes-detail.svg" if matching else "")
        bottom = application_y + 246
    workspace_surface(c, WORKSPACE_X, application_y, REPORT_WIDTH, bottom - application_y, before=application_surface)
    if platform != "windows":
        preview_menus(c, menus)
    c.fit_height(bottom + 24)
    return c


def guest_entry() -> Canvas:
    c = Canvas("guest-entry", "Loom private control center", "", "private entry", "overview")
    c.parts.clear()
    c.body_start = None
    compound, transform = logo_geometry()
    c.add(f'<rect width="1586" height="{c.height}" fill="{PAGE_BG}"/>')
    c.add('<rect width="1586" height="58" fill="#FFFFFF"/>')
    c.line(0, 57, 1586, 57)
    c.add(f'<svg x="18" y="8" width="39" height="39" viewBox="127 112 1000 1000"><g transform="{transform}"><path d="{compound}" fill="#252927" fill-rule="evenodd" clip-rule="evenodd"/></g></svg>')
    c.txt(65, 36, "LOOM", "section")
    c.txt(1546, 35, "Private site", "small muted", "end")
    c.txt(FLOW_X, 129, "Private site reached", "title")
    c.txt(FLOW_X, 158, "https://control.loom/", "body mono muted")
    c.txt(FLOW_X, 189, "Install your administrator certificate to open the control center.", "body")
    workspace_surface(c, FLOW_X, 216, FLOW_EDGE - FLOW_X, 276)
    workspace_section(c, FLOW_X, 216, FLOW_EDGE - FLOW_X, "Administrator access", "icon-lock", first=True)
    c.txt(FLOW_LEFT, 287, "1", "body muted")
    c.txt(FLOW_LEFT + 30, 287, "Retrieve the administrator package", "section")
    c.txt(FLOW_LEFT + 30, 313, "Retrieve admin.p12 and its separate password file through the protected operator channel.", "small muted")
    c.line(FLOW_X, 337, FLOW_EDGE, 337, kind="section-rule")
    c.txt(FLOW_LEFT, 368, "2", "body muted")
    c.txt(FLOW_LEFT + 30, 368, "Import the certificate into your browser", "section")
    c.txt(FLOW_LEFT + 30, 394, "Reload this private address and select the administrator certificate when prompted.", "small muted")
    flow_actions(c, 418, "Reload with certificate", secondary="", primary_w=238, in_surface=True, padding=16,
                 meta="Administrator authentication is required to view management data.")
    c.fit_height(540)
    return c


def access_grant_change(c: Canvas, y: int, *, draft: bool = False) -> int:
    prior, updated = ACCESS_GRANT_CHANGE
    service = POLICY_FIXTURES[updated]["service"]
    status = f"{service} · unsaved" if draft else service
    flow_section(c, y, "Grant change", "icon-path", status, tone="amber" if draft else "muted")
    for x, label, policy, description in (
        (FLOW_LEFT, "Currently granted" if draft else "Previously granted", prior, "Fixed exit via internet-exit"),
        (821, "Grant after save" if draft else "Granted on control-a", updated, "Direct only"),
    ):
        c.txt(x, y + 70, label, "small muted")
        c.txt(x, y + 98, policy, "section mono")
        c.txt(x, y + 122, description, "small muted")
    c.add(f'<path d="M635 {y + 92}H785" class="selected"/>')
    return y + 148


def operations() -> Canvas:
    device = ACCESS_EDIT_DEVICE
    _, policy = ACCESS_GRANT_CHANGE
    c = flow_canvas("operations", "Device access saved", device,
                    f"devices / {device} / save result")
    c.role = "group"
    c.add(f'<g data-ui="access-result" data-device="{device}" data-policy="{policy}" data-state="accepted">')
    flow_section(c, FLOW_TOP, "Save status", "icon-signed")
    c.line(793, 226, 793, 314, kind="panel-column")
    c.txt(FLOW_LEFT, 255, "Local acceptance", "small muted")
    c.txt(FLOW_LEFT, 285, "Saved on control-a", "section green")
    c.txt(821, 255, "Device application", "small muted")
    c.txt(821, 285, "Unknown", "section amber")

    readbacks = access_grant_change(c, 314)
    flow_section(c, readbacks, "Save and application readback", "icon-events")
    for x, label in ((FLOW_LEFT, "Readback"), (619, "Evidence"), (FLOW_RIGHT, "Result")):
        c.txt(x, readbacks + 68, label, "column-label muted", "end" if x == FLOW_RIGHT else "start")
    top = readbacks + 84
    for index, (key, label, detail, result, tone) in enumerate((
        ("policy", "Granted policy", f"{policy} · reusable shared policy", "Existing", "muted"),
        ("authorization", "Device authorization", "Grant accepted by control-a", "Saved", "green"),
        ("replication", "Other controls", "No peer confirmation yet", "Unknown", "amber"),
        ("configuration", "Device configuration", "No report matches the saved configuration", "Unknown", "amber"),
        ("runtime", "Runtime", "No fresh report for this configuration", "Unknown", "amber"),
        ("business", "media availability", "No business result for this grant", "Unknown", "amber"),
    )):
        y = top + index * 48
        c.add(f'<g data-ui="save-readback" data-field="{key}" data-result="{result.lower()}">')
        c.line(FLOW_X, y, FLOW_EDGE, y, kind="table-rule")
        c.txt(FLOW_LEFT, y + 29, label, "body")
        c.txt(619, y + 29, detail, "small muted")
        c.txt(FLOW_RIGHT, y + 29, result, "small " + tone, "end")
        c.add('</g>')
    c.add(f'<g data-ui="navigation" data-route="/devices/{device}">')
    actions_y = top + 6 * 48
    flow_actions(c, actions_y, "Back to device", secondary="", in_surface=True,
                 href="02-nodes-detail.svg#detail-access")
    c.add('</g></g>')
    flow_surface(c, actions_y + 88)
    return c


POLICY_CONTROL_X = 620
POLICY_NODE_PICKER_WIDTH = 704


def node_menu_trigger(c: Canvas, y: int, height: int) -> None:
    right = POLICY_CONTROL_X + POLICY_NODE_PICKER_WIDTH
    for expanded, action, target in (
        (True, "close", "entry-nodes-collapsed"),
        (False, "open", "entry-nodes-expanded"),
    ):
        c.add(f'<a id="entry-nodes-{action}" href="#{target}" aria-label="{action.capitalize()} eligible nodes" '
              f'aria-controls="entry-node-options" aria-expanded="{str(expanded).lower()}">')
        c.rect(right - 44, y + 1, 43, height - 2, "transparent", "none", 4)
        if expanded:
            c.add(f'<g transform="rotate(180 {right - 16} {y + 23})">')
        c.icon("icon-chevron", right - 24, y + 15)
        if expanded:
            c.add('</g>')
        c.add('</a>')


def entry_node_options(c: Canvas, y: int, nodes: tuple[str, ...]) -> None:
    x, width = POLICY_CONTROL_X, POLICY_NODE_PICKER_WIDTH
    options = (("demo-control-a", "control + forward"), ("demo-egress-e", "internet_egress"))
    c.add('<g id="entry-nodes-expanded" display="none"/><g id="entry-nodes-collapsed" display="none"/>')
    c.add("""<style>
    #entry-nodes-open { display:none; }
    svg:has(#entry-nodes-collapsed:target) #entry-nodes-open { display:inline; }
    svg:has(#entry-nodes-collapsed:target) #entry-nodes-close,
    svg:has(#entry-nodes-collapsed:target) #entry-node-options { display:none; }
    #entry-node-options > rect:first-child { filter:drop-shadow(0 6px 10px #172d2524); }
    </style>""")
    c.add('<g id="entry-node-options" data-ui="policy-node-options" role="listbox" aria-label="Entry node" '
          'aria-multiselectable="true" data-close-on-select="false">')
    c.rect(x, y, width, 32 + len(options) * TABLE_ROW_HEIGHT, "#FFFFFF", "#CAD5CE", 5)
    c.txt(x + 16, y + 21, "Eligible nodes", "column-label muted")
    c.txt(x + width - 16, y + 21, f"{len(nodes)} selected · select one or more", "small muted", "end")
    for index, (node, description) in enumerate(options):
        row_y = y + 32 + index * TABLE_ROW_HEIGHT
        selected = node in nodes
        c.add(f'<g data-ui="policy-node-option" role="option" data-value="{node}" aria-selected="{str(selected).lower()}">')
        if selected:
            c.rect(x + 8, row_y, width - 16, TABLE_ROW_HEIGHT - 2, "#F0F7F3", "none", 3)
        c.rect(x + 16, row_y + 9, 17, 17, "#248F64" if selected else "#FFFFFF", "#248F64" if selected else "#BCC8C0", 3)
        if selected:
            c.txt(x + 25, row_y + 22, "✓", "small white", "middle")
        c.txt(x + 44, row_y + 23, node, "body")
        c.txt(x + width - 16, row_y + 23, description, "small muted", "end")
        c.add('</g>')
    c.add('</g>')


def policy_range(c: Canvas, y: int, label: str, field: str, *, mode: str = "any",
                 nodes: tuple[str, ...] = (), preview_menu: bool = False) -> tuple[int, int | None]:
    x, width = POLICY_CONTROL_X, POLICY_NODE_PICKER_WIDTH
    menu_y = None
    c.add(f'<g data-ui="policy-range" data-field="{field}" data-mode="{mode}" data-options="any only none">')
    c.txt(WORKSPACE_LEFT, y + 22, label, "body")
    c.add(f'<g data-ui="policy-range-mode" role="radiogroup" aria-label="{escape(label)}">')
    for offset, value, title in ((8, "any", "Unrestricted"), (158, "only", "Selected nodes"), (330, "none", "None")):
        center = x + offset
        selected = mode == value
        c.add(f'<g role="radio" data-value="{value}" aria-checked="{str(selected).lower()}">')
        c.circle(center, y + 17, 8, "#FFFFFF", "#248F64" if selected else "#BCC8C0")
        if selected:
            c.circle(center, y + 17, 4, "#248F64")
        c.txt(center + 20, y + 22, title, "body green" if selected else "body")
        c.add('</g>')
    c.add('</g>')
    if mode == "only":
        field_y = y + 35
        c.add('<g data-ui="policy-node-picker">')
        height = tag_selector(c, x, field_y, width, tuple((node, node) for node in nodes), field=field,
                              placeholder="Search nodes…", chevron=not preview_menu)
        field_end = field_y + height
        if preview_menu:
            node_menu_trigger(c, field_y, height)
            menu_y = field_end + 8
        c.add('</g>')
        bottom = field_end + 22
        c.txt(x, bottom, "Select at least one node. Selection order does not define a route.", "small muted")
    else:
        hint = "All current and future eligible nodes." if mode == "any" else (
            "No intermediate nodes; a one-hop path may still be allowed." if field == "forwarding-nodes"
            else "No managed paths." if field == "data-entries" else "No managed internet exits.")
        bottom = y + 44
        c.txt(x, bottom, hint, "small muted")
    c.add('</g>')
    return bottom + 17, menu_y


def policies(*, lan: bool = False, new_for: str = "") -> Canvas:
    new = bool(new_for)
    if new:
        policy, name = {
            "demo-private": ("demo-private-access", "Private access"),
            "demo-video": ("demo-media-policy", "Media via managed exit"),
            "demo-office": ("demo-office-policy", "Office access"),
        }[new_for]
        service = new_for
        lan = service == "demo-office"
    else:
        policy, name = ("demo-lan-policy", "Office LAN access") if lan else ("demo-policy", "Media access")
        service = POLICY_FIXTURES[policy]["service"]
    managed = not lan and service == "demo-video"
    target = SERVICE_FIXTURES[service]["target"]
    c = Canvas("policies-new" if new else "policies-lan" if lan else "policies", "Access policies",
               "Define how devices with a policy may reach its service.",
               "access configuration", "policies", show_status=False, heading_baselines=WORKSPACE_HEADING)
    intent_tabs(c, "Policies")
    if not new:
        href = "06-policies-new.svg#new-policy-office" if lan else "06-policies-new.svg"
        c.add(f'<a href="{href}" data-ui="new-policy">')
        c.button(1438, 114, 124, "+ New policy", True, height=40)
        c.add('</a>')
    catalog_rail(c, "Policy directory", "Policy or service", (
        ("demo-policy", "Media traffic", "Fixed exit, 1 device"),
        ("demo-direct-policy", "Media traffic", "Direct, no devices"),
        ("demo-lan-policy", "Office network", "Fixed gateway, no devices"),
    ), selected="" if new else policy, service_filter=True,
        footer=("Assign from device details", "/devices/demo-forward-c", "02-nodes-detail.svg#detail-access"))

    left, right = WORKSPACE_LEFT, WORKSPACE_RIGHT
    width = right - left
    surface = len(c.parts)
    c.add(f'<g data-ui="policy-editor" data-policy="{policy}" data-service="{service}" data-state="{"new-draft" if new else "shared-edit"}">')
    intent_section(c, INTENT_TOP, "New policy" if new else name, "icon-signed",
                   "Unsaved draft" if new else "", tone="amber")
    if not new:
        c.txt(right, INTENT_TOP + 27, "Policy ID   " + policy, "small mono muted", "end", literal=True)
        c.txt(left, 315, "Display name", "column-label")
        flow_input(c, left, 327, 400, name)

    second_column = 824
    service_x = left if new else second_column
    c.add(f'<g data-ui="policy-service" data-service="{service}" aria-readonly="{str(not new).lower()}">')
    c.txt(service_x, 315, "Service", "column-label")
    if new:
        flow_input(c, left, 327, 400, service, dropdown=True)
        c.txt(second_column, 315, "LAN mapping" if lan else "Traffic range", "column-label muted")
    else:
        c.txt(service_x, 342, service, "body")
        flow_link(c, right, 315, "View service", f"/services?service={service}", anchor="end", href="05-services-lan.svg" if lan else "05-services.svg")
    c.txt(second_column, 354 if new else 364, target, "body mono muted" if new else "small mono muted")
    c.add('</g>')

    if new:
        c.txt(left, 388, "Policy ID", "column-label")
        flow_input(c, left, 400, 400, policy)
        c.txt(second_column, 388, "Display name", "column-label")
        flow_input(c, second_column, 400, 400, name)

    y = 464 if new else 391
    intent_section(c, y, "LAN destination" if lan else "Internet exit",
                   "icon-topology" if lan else "icon-path")
    c.add('<g data-ui="policy-effect" data-value="allow" aria-readonly="true">')
    c.txt(right, y + 27, "Access allowed", "small green", "end")
    c.add('</g>')
    if lan:
        c.add('<g data-ui="fixed-lan-gateway" data-node="demo-forward-c" aria-readonly="true">')
        c.txt(left, y + 65, "Virtual prefix", "small muted")
        c.txt(left, y + 88, "198.51.100.0/24", "section mono")
        c.txt(second_column, y + 65, "Fixed gateway", "small muted")
        c.txt(second_column, y + 88, "demo-forward-c", "body mono")
        flow_link(c, right, y + 88, "View address mapping", "/services?service=demo-office", anchor="end", href="05-services-lan.svg")
        c.add('</g>')
        y += 111
    else:
        c.add('<g data-ui="exit-mode" role="radiogroup" aria-label="Internet exit">')
        choices = ((left, "direct", "Direct from device"), (left + 192, "managed", "Managed exit"))
        if not managed:
            choices += ((left + 354, "auto", "Auto"),)
        for x, mode, label in choices:
            selected = mode == ("managed" if managed else "direct")
            c.add(f'<g role="radio" data-value="{mode}" aria-checked="{str(selected).lower()}" aria-disabled="false">')
            c.circle(x + 8, y + 66, 8, "#FFFFFF", ACTION_GREEN if selected else "#BCC8C0")
            if selected:
                c.circle(x + 8, y + 66, 4, ACTION_GREEN)
            c.txt(x + 28, y + 71, label, "body green" if selected else "body")
            c.add('</g>')
        c.add('</g>')
        if managed:
            c.add('<g data-ui="policy-range" data-field="internet-exits" data-mode="only">')
            c.txt(left, y + 117, "Fixed managed exit", "column-label")
            tag_selector(c, POLICY_CONTROL_X, y + 91, 560, (("demo-egress-e", "demo-egress-e"),),
                         field="internet-exits", placeholder="Select an exit", multiple=False)
            c.add('</g>')
            c.txt(right, y + 71, "This traffic range requires one fixed exit.", "small muted", "end")
            y += 152
        else:
            c.txt(right, y + 71, "Auto is available for this single endpoint.", "small muted", "end")
            y += 95

    entry_menu_y = None
    entry_nodes = ("demo-control-a",) if lan and not new else ()
    if lan or managed:
        intent_section(c, y, "Paths through Loom", "icon-path")
        y, entry_menu_y = policy_range(c, y + 45, "Entry node", "data-entries",
                                       mode="only" if entry_nodes else "any", nodes=entry_nodes,
                                       preview_menu=bool(entry_nodes))
        c.line(left, y, right, y)
        y, _ = policy_range(c, y + 8, "Relay nodes", "forwarding-nodes")
        c.add('<g data-ui="advanced-policy-rules" aria-expanded="false">')
        c.line(WORKSPACE_MAIN_X, y, WORKSPACE_RIGHT_EDGE, y, kind="section-rule")
        c.txt(left, y + 27, "› Advanced restrictions", "body")
        c.txt(right, y + 27, "No additional node limit", "small muted", "end")
        c.add('</g>')
        y += 44

    intent_section(c, y, "Rule preview", "icon-signed", "Draft" if new or lan else "")
    if lan:
        entry = "Eligible entry" if new else "Entry control-a"
        preview = entry + " → optional relay → fixed LAN gateway relay-west"
    elif managed:
        preview = "Eligible entry → optional relay → internet-exit"
    else:
        preview = "Direct → private.example:443"
    c.txt(left, y + 68, preview, "body mono")
    if new:
        c.txt(left, y + 93, "Assign this policy from a device or an invitation after saving.", "small muted")
        flow_actions(c, y + 111, "Create policy", x=left, w=width, secondary="Cancel",
                     meta="No device assignments", primary_w=180, padding=16)
        bottom = y + 185
    else:
        c.add(f'<g data-ui="policy-assignments" data-policy="{policy}">')
        c.txt(left, y + 93, "Shared change affects 0 devices and 0 active invitations" if lan else
              "Shared change affects 1 device and 0 active invitations", "small muted")
        if not lan:
            flow_link(c, right, y + 93, "View android-phone", "/devices/demo-phone-f", anchor="end")
        c.add('</g>')
        flow_actions(c, y + 111, "Save shared policy", x=left, w=width, secondary="Discard", primary_w=210, padding=16)
        c.txt(left, y + 195, "Save a copy to assign these rules separately to a device.", "small muted")
        flow_link(c, right, y + 195, "Copy policy", f"/policies?copy={policy}", anchor="end")
        c.line(WORKSPACE_MAIN_X, y + 215, WORKSPACE_RIGHT_EDGE, y + 215, kind="section-rule")
        c.txt(left, y + 245, "Delete policy", "body red")
        c.txt(left + 136, y + 245, "Withdraws access granted by this policy.", "small muted")
        bottom = y + 270
    # Draw the menu above the completed form. Only the trigger contributes to its row height.
    if entry_menu_y is not None:
        entry_node_options(c, entry_menu_y, entry_nodes)
    c.add('</g>')
    workspace_surface(c, WORKSPACE_MAIN_X, INTENT_TOP, WORKSPACE_MAIN_W, bottom - INTENT_TOP, before=surface)
    c.fit_height(bottom + 24)
    return c


def new_policy() -> Canvas:
    drafts = {key: policies(new_for=service) for key, service in (
        ("private", "demo-private"), ("media", "demo-video"), ("office", "demo-office"),
    )}
    canvas = drafts["media"]
    height = max(draft.height for draft in drafts.values())
    parts = [f'<rect width="1586" height="{height}" fill="{PAGE_BG}"/>']
    rules = ['.new-policy-draft {display:none}', '#new-policy-draft-media {display:inline}',
             'svg:has(.new-policy-target:target) #new-policy-draft-media {display:none}']
    for key, draft in drafts.items():
        parts.append(f'<g id="new-policy-{key}" class="new-policy-target"/>')
        rules.append(f'svg:has(#new-policy-{key}:target) #new-policy-draft-{key} {{display:inline}}')
        parts.extend((f'<g id="new-policy-draft-{key}" class="new-policy-draft">', *draft.layout_parts(), '</g>'))
    parts.append('<style><![CDATA[' + "\n".join(rules) + ']]></style>')
    canvas.parts = parts
    canvas.body_start = None
    canvas.height = height
    return canvas


def device_access_edit() -> Canvas:
    device = ACCESS_EDIT_DEVICE
    prior, policy = ACCESS_GRANT_CHANGE
    c = flow_canvas("device-access-edit", "Edit access policies", f"{device} · Linux / amd64 · access + forward",
                    f"devices / {device} / access")
    c.role = "group"
    c.add(f'<g data-ui="access-edit" data-device="{device}" data-state="draft" data-source-policy="{prior}" data-policy="{policy}">')
    end = policy_picker(c, FLOW_TOP, (policy,), device=device, band=True)
    actions_y = access_grant_change(c, end, draft=True)
    c.add(f'<g data-ui="submit-access" data-device="{device}" data-submit-scope="policy-ids" data-next-route="/devices/{device}/access/result">')
    flow_actions(c, actions_y, "Save device access", meta="1 policy · 1 service", in_surface=True,
                 href="02-nodes-access-result.svg")
    c.add('</g></g>')
    flow_surface(c, actions_y + 88)
    return c


DETAIL_RAIL_WIDTH = 270
DETAIL_TOP = 186
DETAIL_X = 24 + DETAIL_RAIL_WIDTH + 24
DETAIL_EDGE = 1562
DETAIL_LEFT, DETAIL_RIGHT = DETAIL_X + 24, DETAIL_EDGE - 24
DETAIL_HEADER_END = DETAIL_TOP + 48


def device_detail_frame(device: str, name: str, subtitle: str, sections: tuple, *, context: str = "", joined: bool = True) -> Canvas:
    prefix = "detail-" + (context + "-" if context else "")
    target_class = "join-detail-target" if context else "detail-target"
    target_selector = "." + target_class + ("-" + context if context else "")
    scope = f"#detail-context-{context} " if context else ""
    c = Canvas("device-detail", name, subtitle, "devices / detail", "nodes",
               height=1040, show_status=False)
    c.role = "group"
    flow_link(c, 24, 80, "← All devices", "/devices", href="02-nodes.svg")
    if joined:
        flow_link(c, DETAIL_EDGE, 110, "View in topology", f"/topology?device={device}", anchor="end")
    else:
        c.txt(DETAIL_EDGE, 110, "Pending join · not authorized", "small muted", "end")
    c.body_start = len(c.parts)
    # Same-file fragment links switch presentation only; no script or new state.
    css = [
        f"{scope}.detail-panel {{ display:none; }} #{prefix}panel-overview {{ display:inline; }}",
        ".detail-nav { cursor:pointer; text-decoration:none; }",
        ".detail-nav-bg, .detail-nav-mark { fill:transparent; }",
        ".detail-nav-label { font-weight:400; }",
        f"#{prefix}nav-overview .detail-nav-bg {{ fill:#EDF4FB; }}",
        f"#{prefix}nav-overview .detail-nav-mark {{ fill:#4D78D1; }}",
        f"#{prefix}nav-overview .detail-nav-label {{ font-weight:600; }}",
        f"svg:has({target_selector}:target) #{prefix}panel-overview {{ display:none; }}",
        f"svg:has({target_selector}:target) #{prefix}nav-overview .detail-nav-bg, svg:has({target_selector}:target) #{prefix}nav-overview .detail-nav-mark {{ fill:transparent; }}",
        f"svg:has({target_selector}:target) #{prefix}nav-overview .detail-nav-label {{ font-weight:400; }}",
        ".detail-nav:hover .detail-nav-bg { stroke:#B7CABC; }",
        ".detail-nav:focus-visible { outline:none; }",
        ".detail-nav:focus-visible .detail-nav-bg { stroke:#248F64; stroke-width:2; }",
    ]
    for key, _, _ in sections:
        css.extend((
            f"svg:has(#{prefix}{key}:target) #{prefix}panel-{key} {{ display:inline; }}",
            f"svg:has(#{prefix}{key}:target) #{prefix}nav-{key} .detail-nav-bg {{ fill:#EDF4FB; }}",
            f"svg:has(#{prefix}{key}:target) #{prefix}nav-{key} .detail-nav-mark {{ fill:#4D78D1; }}",
            f"svg:has(#{prefix}{key}:target) #{prefix}nav-{key} .detail-nav-label {{ font-weight:600; }}",
        ))
    c.add('<style><![CDATA[' + "\n".join(css) + ']]></style>')
    for key, _, _ in sections:
        classes = target_class + (" " + target_class + "-" + context if context else "")
        c.add(f'<g id="{prefix}{key}" class="{classes}"/>')
    c.add(f'<g data-ui="device-detail" data-device="{device}" data-route="/devices/{device}">')
    c.add('<g data-ui="device-section-navigation" role="navigation" aria-label="Device sections">')
    top = DETAIL_TOP + 60
    row_height = 70
    workspace_surface(c, 24, DETAIL_TOP, DETAIL_RAIL_WIDTH, top - DETAIL_TOP + len(sections) * row_height + 8, sidebar=True)
    c.txt(44, DETAIL_TOP + 31, "Device sections", "section")
    c.line(24, DETAIL_HEADER_END, 24 + DETAIL_RAIL_WIDTH, DETAIL_HEADER_END, kind="panel-header")
    for index, (key, label, description) in enumerate(sections):
        y = top + index * row_height
        c.add(f'<a id="{prefix}nav-{key}" class="detail-nav" href="#{prefix}{key}" data-ui="device-section-link" data-section="{key}" aria-label="{escape(label)}" aria-controls="{prefix}panel-{key}">')
        c.add(f'<rect class="detail-nav-bg" x="36" y="{y}" width="{DETAIL_RAIL_WIDTH - 24}" height="62" rx="5" stroke="none"/>')
        c.add(f'<rect class="detail-nav-mark" x="36" y="{y + 10}" width="3" height="42"/>')
        c.txt(52, y + 24, label, "body detail-nav-label")
        c.txt(52, y + 45, description, "small muted")
        c.txt(24 + DETAIL_RAIL_WIDTH - 24, y + 24, "›", "body muted", "end")
        c.add('</a>')
    c.add('</g>')
    return c


def device_detail_panel(c: Canvas, prefix: str, key: str, label: str, bottom: int) -> None:
    c.add(f'<g id="{prefix}panel-{key}" class="detail-panel" data-ui="device-section" data-section="{key}" role="region" aria-label="{escape(label)}">')
    workspace_surface(c, DETAIL_X, DETAIL_TOP, DETAIL_EDGE - DETAIL_X, bottom - DETAIL_TOP)
    c.txt(DETAIL_LEFT, DETAIL_TOP + 31, label, "section")


def device_detail_subsection(c: Canvas, y: int, label: str, icon: str, note: str = "", *, tone: str = "muted") -> None:
    workspace_section(c, DETAIL_X, y, DETAIL_EDGE - DETAIL_X, label, icon, note, tone=tone)


def device_detail_metrics(c: Canvas, y: int, metrics: tuple[tuple[str, str, str], ...]) -> None:
    width = (DETAIL_EDGE - DETAIL_X) // len(metrics)
    for index, (label, value, tone) in enumerate(metrics):
        edge = DETAIL_X + index * width
        if index:
            c.line(edge, y - 16, edge, y + 46, kind="panel-column")
        x = edge + 24
        c.txt(x, y, label, "small muted")
        c.txt(x, y + 33, value, "metric " + tone)


def current_device_detail() -> Canvas:
    device = ACCESS_EDIT_DEVICE
    sections = (
        ("overview", "Overview", "Status, configuration and RX / TX"),
        ("access", "Access policies", "1 policy · 1 service"),
        ("forwarding", "Forwarding & LAN", "1 resource · 1 link · 1 LAN service"),
        ("identity", "Identity & actions", "Joining, execution and permissions"),
    )
    c = device_detail_frame(device, device, "Linux · amd64 · access + forward", sections)
    left, right = DETAIL_LEFT, DETAIL_RIGHT

    device_detail_panel(c, "detail-", "overview", "Overview", 982)
    c.txt(right, DETAIL_TOP + 31, "Authorization saved on control-a", "small green", "end")
    device_detail_subsection(c, DETAIL_HEADER_END, "Device status", "icon-node")
    device_detail_metrics(c, 305, (("Authorization", "Effective", "green"),
                                   ("Configuration", "Unknown", "amber"),
                                   ("Runtime", "Unknown", "amber")))
    c.txt(left, 375, "Waiting for the device to report the saved configuration and its current runtime.", "small muted")
    flow_link(c, right, 375, "View runtime report →", f"/devices/{device}/runtime", anchor="end")
    device_detail_subsection(c, 397, "Interface traffic", "icon-path", "Last 24 hours · observed counters")
    rx = traffic_series(device=device, direction="rx")
    tx = traffic_series(device=device)
    device_detail_metrics(c, 467, (("Observed RX", byte_size(traffic_total(rx)), "numeric"),
                                   ("Observed TX", byte_size(traffic_total(tx)), "numeric"),
                                   ("Hours with deltas", "22 / 24", "numeric")))
    c.rect(left, 534, 8, 8, "#8CCCB0", "none", 2)
    c.txt(left + 16, 542, "RX", "tiny muted")
    c.rect(left + 60, 534, 8, 8, "#5D89C5", "none", 2)
    c.txt(left + 76, 542, "TX", "tiny muted")
    c.txt(right, 542, "Dashed columns · unknown", "tiny muted", "end")
    traffic_chart(c, left + 24, 581, right - left - 24, 168, ((rx, "#8CCCB0"), (tx, "#5D89C5")))
    c.txt(left, 805, "Invalid counter intervals are excluded. Historical traffic does not confirm the current runtime.", "small muted")
    device_detail_subsection(c, 830, "Latest access change", "icon-events")
    c.add('<a href="#detail-access" data-ui="detail-shortcut" aria-label="View access policies">')
    c.txt(right, 857, "View access policies →", "small green", "end")
    c.add('</a>')
    c.txt(left, 909, "media-access → direct-access · service media", "body mono")
    c.txt(left, 944, "Access grants saved. Configuration and business results are still unknown.", "small muted")
    c.add('</g>')

    device_detail_panel(c, "detail-", "access", "Access policies", 774)
    c.add(f'<g data-ui="navigation" data-route="/devices/{device}/access">')
    c.button(right - 202, 193, 202, "Edit access policies", True, height=34)
    c.add('</g>')
    device_detail_subsection(c, DETAIL_HEADER_END, "Authorized policies", "icon-signed")
    c.txt(left, 305, "The client chooses from these policies for each enabled service.", "small muted")
    c.add('<g data-ui="service-access" data-role="access" data-policy="demo-direct-policy" data-service="demo-video">')
    for x, label in ((left, "Policy"), (726, "Service"), (1214, "Business")):
        c.txt(x, 346, label, "column-label muted")
    c.line(DETAIL_X, 363, DETAIL_EDGE, 363, kind="table-rule")
    c.txt(left, 400, "demo-direct-policy", "body mono")
    c.txt(726, 400, "demo-video", "body mono")
    c.txt(1214, 400, "unknown", "body amber")
    c.txt(left, 430, "Direct only · existing shared policy", "small muted")
    c.txt(726, 430, "media.example + .cdn.media.example", "small mono muted")
    c.line(DETAIL_X, 451, DETAIL_EDGE, 451, kind="table-rule")
    flow_link(c, left, 485, "Change policy →", f"/devices/{device}/access")
    flow_link(c, right, 485, "View shared policy →", "/policies/demo-direct-policy", anchor="end")
    c.txt(left, 521, "Access grants are saved on control-a. Shared policy rules have not changed.", "small muted")
    flow_link(c, right, 521, "+ Assign another policy", f"/devices/{device}/access", anchor="end")
    c.txt(left, 550, "Adding an option preserves the client’s current selection.", "small muted")
    device_detail_subsection(c, 574, "Current media path", "icon-path", "Service · media")
    c.txt(left, 654, "Unknown · no current selected path", "body amber")
    c.txt(left, 688, "Awaiting path and business results for the current configuration.", "small muted")
    flow_link(c, left, 731, "View live paths →", f"/routing?device={device}&service=demo-video")
    c.add('</g></g>')

    device_detail_panel(c, "detail-", "forwarding", "Forwarding & LAN", 773)
    c.txt(right, DETAIL_TOP + 31, "Role · forward", "small muted", "end")
    c.add('<g data-ui="forwarding" data-role="forward">')
    device_detail_subsection(c, DETAIL_HEADER_END, "Resources and relay links", "icon-topology")
    c.rows(left, 310, (196, 330, 462, 208), ("Type", "Resource / LinkID", "Evidence", "Result"), [
        ("WG resource", "demo-wg-forward-c", "Current transport action", "available"),
        ("Relay link", "demo-link-c-cb", "No report for new spec", "unknown"),
    ], 62, True, edges=(DETAIL_X, DETAIL_EDGE))
    c.txt(left, 486, "Each resource and link has its own observation. Service access is checked separately.", "small muted")
    device_detail_subsection(c, 510, "LAN services provided", "icon-service")
    flow_link(c, right, 537, "+ Create LAN service", f"/devices/{device}/lan/new", anchor="end")
    c.txt(left, 585, "demo-office", "body mono")
    c.txt(right, 585, "Fixed gateway · this device", "small muted", "end")
    for x, label, value in ((left, "Reported local prefix", "192.0.2.0/24"),
                            (756, "Virtual prefix", "198.51.100.0/24"),
                            (1170, "Gateway node", device)):
        c.txt(x, 629, label, "small muted")
        c.txt(x, 661, value, "body mono")
    c.txt(left, 702, "Other devices select a policy for this LAN service to access the network behind this gateway.", "small muted")
    flow_link(c, left, 739, "Open office-network in Services →", "/services/demo-office")
    c.add('</g></g>')

    device_detail_panel(c, "detail-", "identity", "Identity & actions", 917)
    device_detail_subsection(c, DETAIL_HEADER_END, "Device identity", "icon-node")
    for y, label, value in ((308, "Device ID", device), (350, "Platform", "Linux · amd64")):
        c.txt(left, y, label, "small muted")
        c.txt(690, y, value, "body mono" if label == "Device ID" else "body")
    c.txt(left, 394, "Roles", "small muted")
    c.add('<g data-ui="device-roles">')
    c.pill(690, 376, 99, "access", h=28)
    c.pill(801, 376, 105, "forward", h=28)
    c.add('</g>')
    flow_link(c, right, 394, "Edit roles →", f"/devices/{device}/roles", anchor="end")
    device_detail_subsection(c, 425, "Joining & execution", "icon-events")
    flow_link(c, right, 452, "View history →", f"/devices/{device}/history", anchor="end")
    c.txt(left, 505, "Installation", "body")
    c.txt(690, 505, "Unknown · no retained execution result", "small muted")
    c.txt(left, 545, "Device identity", "body")
    c.txt(690, 545, "Bound · device key registered", "small green")
    c.txt(left, 585, "Joining", "body")
    c.txt(690, 585, "Completed · invitation consumed", "small green")
    c.txt(left, 622, "Current configuration and runtime are shown in Overview. Joining stays completed.", "small muted")
    device_detail_subsection(c, 648, "Device actions", "icon-lock")
    c.txt(left, 728, "Revoke authorization", "body tab-current")
    c.txt(left, 758, "Remove this device's permissions while retaining its identity.", "small muted")
    c.add(f'<g data-ui="device-action" data-action="review-revocation" data-device="{device}">')
    c.txt(right, 728, "Review revocation →", "small red", "end")
    c.add('</g>')
    c.line(DETAIL_X, 782, DETAIL_EDGE, 782, kind="table-rule")
    c.txt(left, 820, "Delete device identity", "body tab-current")
    c.txt(left, 850, "Remove the device and its authorization. This identity cannot join again.", "small muted")
    c.add(f'<g data-ui="device-action" data-action="review-deletion" data-device="{device}">')
    c.txt(right, 820, "Review deletion →", "small red", "end")
    c.add('</g>')
    c.txt(left, 880, "If the identity is lost, delete this node and use Add Device.", "small muted")
    c.add('</g></g>')
    return c


# Fixed snapshots, not a client-side join state machine. Links select a drawing.
JOIN_DETAIL_VIEWS = (
    ("qr-waiting", "qr", "open"),
    ("qr-joined", "qr", "completed"),
    ("script-waiting", "script", "open"),
    ("script-joined", "script", "completed"),
    ("ssh-joined", "ssh", "completed"),
    ("ssh-failed", "ssh", "open"),
    ("ssh-unconfirmed", "ssh", "open"),
    ("control-waiting", "control", "bound"),
    ("control-joined", "control", "completed"),
)


def join_device_detail(context: str, method: str, state: str) -> Canvas:
    scene = JOIN_SCENES[method]
    device, roles = scene["device"], scene["roles"]
    joined = state == "completed"
    bound = state != "open"
    platform = ("Android · arm64" if method == "qr" else "Linux · amd64") if bound or method == "ssh" else "Platform not identified"
    sections = [("overview", "Overview", "Joining, authorization and runtime")]
    if "access" in roles:
        count = len(scene["policies"])
        sections.append(("access", "Access policies", f"{count} selected · {'authorized' if joined else 'not active yet'}"))
    if "forward" in roles or "internet_egress" in roles:
        sections.append(("forwarding", "Forwarding & LAN", "Resources not reported" if joined else "Available after joining"))
    sections.append(("identity", "Identity & actions", "Joining, execution and recovery"))
    c = device_detail_frame(device, scene["name"], platform + " · " + " + ".join(roles), tuple(sections), context=context, joined=joined)
    join_scope(c, method, state)
    prefix = "detail-" + context + "-"
    left, right = DETAIL_LEFT, DETAIL_RIGHT
    value_x = 690
    runtime_failed = context == "script-joined"
    install_failed = context == "ssh-failed"
    join_label = "Joined" if joined else "Waiting for signatures" if method == "control" else "Waiting for device"
    install = ("Completed" if joined else "Failed" if install_failed else "Unknown") if method == "ssh" else "Not reported"
    runtime = "Failed" if runtime_failed else "Unknown"

    def panel(key: str, label: str, bottom: int) -> None:
        device_detail_panel(c, prefix, key, label, bottom)

    def local_link(y: int, label: str, section: str, *, x: int = left, anchor: str = "start") -> None:
        flow_link(c, x, y, label, f"/devices/{device}#{section}", href=f"#{prefix}{section}", anchor=anchor)

    def recovery(y: int) -> None:
        if method == "control" and not joined:
            c.add('<g data-ui="cancel-bound-control" data-effect="request-only">')
            c.button(left, y - 23, 212, "Request cancellation")
            c.add('</g>')
            c.txt(left, y + 37, "Cancellation also needs the current members' majority. The device ID stays reserved until confirmed.", "small muted")
            c.txt(left, y + 66, "If joining completes first, use Delete node to remove the node and all its roles.", "small muted")
        elif not joined:
            if method == "ssh":
                label, fragment = "Check target and continue →", "#ssh-failed" if install_failed else "#ssh-unconfirmed"
            else:
                label, fragment = ("Open QR code →" if method == "qr" else "Open install script →"), ""
            flow_link(c, left, y, label, f'/devices/invites/{scene["invite"]}', href=JOIN_FILES[method] + fragment)
            c.add('<g data-ui="cancel-open-invite" data-effect="cancel-invitation">')
            c.txt(right, y, "Cancel invitation", "small red", "end")
            c.add('</g>')
            c.txt(left, y + 36, "Same invitation and device ID · expires 2030-01-02 00:00 UTC · issued by control-a", "small muted")
            c.txt(left, y + 66, "You can close this page. The client completes joining independently." if method == "qr" else "Closing this page does not cancel the invitation or stop an installation already in progress.", "small muted")
        else:
            if method == "qr":
                flow_link(c, left, y, "Review re-adding →", f"/devices/{device}/rejoin")
            actions = (("member-removal", "Review member removal →"), ("deletion", "Review node deletion →")) if method == "control" else (("revocation", "Review revocation →"), ("deletion", "Review deletion →"))
            for x, (action, label) in zip((right - 190, right), actions):
                c.add(f'<g data-ui="device-action" data-action="review-{action}" data-device="{device}">')
                c.txt(x, y, label, "small red", "end")
                c.add('</g>')
            c.txt(left, y + 36, "Invitation consumed · it is no longer offered for another identity.", "small muted")
            c.txt(left, y + 66, "Member removal keeps other roles; node deletion removes them all. Both need a majority certificate." if method == "control" else "Reconnect with the existing identity. Re-adding is only for replacing a lost identity." if method == "qr" else "If the identity is lost, delete this node and use Add Device. Otherwise reconnect with the existing identity.", "small muted")

    waiting_for_control = method == "control" and not joined
    panel("overview", "Overview", 914 if waiting_for_control else 969)
    if joined:
        c.txt(right, DETAIL_TOP + 31, "Joined · authorization verified", "small green", "end")
    device_detail_subsection(c, DETAIL_HEADER_END, "Device status", "icon-node")
    device_detail_metrics(c, 305, (
        ("Joining", join_label, "green" if joined else "amber"),
        ("Authorization", "Effective" if joined else "Not granted", "green" if joined else "muted"),
        ("Runtime", runtime, "red" if runtime_failed else "amber"),
    ))
    captions = {
        "qr-waiting": "Scan the invitation in Loom on new-phone. No join request has reached control-a yet.",
        "script-waiting": "Run the generated script on new-relay. No join request has reached control-a yet.",
        "ssh-unconfirmed": "SSH disconnected before the execution result arrived. The installation may have continued.",
        "ssh-failed": "The SSH executor reported a full target disk. No installation or device claim completed.",
        "control-waiting": "The device key is bound. Both forward and control wait for the member certificate.",
        "qr-joined": "The client has joined. Configuration, runtime and service results have not been reported yet.",
        "script-joined": "Joining is complete. The latest device report says the configured runtime could not start.",
        "ssh-joined": "SSH installation and joining completed. The device has not reported its current runtime yet.",
        "control-joined": "The majority certificate is verified. The requested roles are active; runtime is still unknown.",
    }
    c.txt(left, 375, captions[context], "small muted")
    if waiting_for_control:
        device_detail_subsection(c, 399, "Member signatures", "icon-signed", "1 of 2 required", tone="amber")
        c.txt(left, 469, "Current members sign the same change automatically. No second administrator approval is needed.", "small muted")
        for y, member, result, tone in ((526, "demo-control-a", "Received", "green"), (590, "demo-control-b", "Pending", "amber")):
            c.txt(left, y, member, "body mono")
            c.txt(right, y, result, "body " + tone, "end")
            c.line(DETAIL_X, y + 24, DETAIL_EDGE, y + 24, kind="table-rule")
        c.txt(left, 657, "No device configuration or temporary membership is granted while signatures are pending.", "small muted")
        local_link(704, "View joining & execution →", "identity")
        device_detail_subsection(c, 732, "Joining actions", "icon-lock")
        recovery(809)
    else:
        device_detail_subsection(c, 399, "Latest results" if joined else "This addition", "icon-events")
        local_link(426, "View joining & execution →", "identity", x=right, anchor="end")
        if joined:
            facts = (("Joining", "Completed", "Member certificate verified" if method == "control" else "Device authorization verified", "green"),
                     ("Configuration", "Received" if runtime_failed else "Unknown", "Reported by this device" if runtime_failed else "No configuration receipt", "green" if runtime_failed else "amber"),
                     ("Runtime", runtime, "Device report · runtime process exited" if runtime_failed else "No current runtime report", "red" if runtime_failed else "amber"))
        else:
            facts = (("Installation" if method != "qr" else "Invitation", install if method != "qr" else "Ready to scan", "SSH executor · target disk is full" if install_failed else "No execution result received" if method != "qr" else "Issued for this device only", "red" if install_failed else "muted"),
                     ("Join request", "Not received", "Read back from control-a", "muted"),
                     ("Device key", "Not bound", "Device ID reserved by this invitation", "muted"))
        for index, (label, value, evidence, tone) in enumerate(facts):
            y = 482 + index * 68
            c.txt(left, y, label, "body")
            c.txt(value_x, y, value, "body " + tone)
            c.txt(right, y, evidence, "small muted", "end")
            c.line(DETAIL_X, y + 26, DETAIL_EDGE, y + 26, kind="table-rule")
        if not joined:
            device_detail_subsection(c, 664, "Invitation actions", "icon-lock")
            recovery(737)
        else:
            local_link(699, "Inspect the reported runtime failure →" if runtime_failed else "View this addition's record →", "identity")
            c.txt(left, 737, "Joining stays completed even when runtime fails or a report is missing.", "small muted")
        device_detail_subsection(c, 825, "Interface traffic", "icon-path", "No samples")
        c.txt(left, 894, "No valid counter history has been received for this device. Missing samples are not zero traffic.", "small muted")
        c.txt(left, 929, "Service availability is measured separately after joining.", "small muted")
    c.add('</g>')

    if "access" in roles:
        footer = 415 + len(scene["policies"]) * 96
        panel("access", "Access policies", footer + 75)
        c.txt(right, DETAIL_TOP + 31, "Authorized selections" if joined else "Selected for joining · not active", "small green" if joined else "small muted", "end")
        device_detail_subsection(c, DETAIL_HEADER_END, "Authorized policies" if joined else "Invitation policies", "icon-signed")
        c.txt(left, 307, "Services come from the selected policies. Shared rules are managed in Policies.", "small muted")
        for x, label in ((left, "Policy"), (726, "Service"), (1214, "Access / business")):
            c.txt(x, 346, label, "column-label muted")
        c.line(DETAIL_X, 363, DETAIL_EDGE, 363, kind="table-rule")
        for index, policy in enumerate(scene["policies"]):
            fixture = POLICY_FIXTURES[policy]
            y = 400 + index * 96
            c.add(f'<g data-ui="service-access" data-policy="{policy}" data-service="{fixture["service"]}" aria-readonly="true">')
            c.txt(left, y, policy, "body mono")
            c.txt(726, y, fixture["service"], "body mono")
            c.txt(1214, y, "Allowed · business unknown" if joined else "Not authorized yet", "small amber" if joined else "small muted")
            c.txt(left, y + 29, fixture["summary"], "small muted")
            c.line(DETAIL_X, y + 54, DETAIL_EDGE, y + 54, kind="table-rule")
            c.add('</g>')
        if joined:
            flow_link(c, left, footer, "Edit selected policies →", f"/devices/{device}/access")
            c.txt(left, footer + 39, "Replacing a selection changes only this device; editing a shared policy affects its other users.", "small muted")
        else:
            c.txt(left, footer, "The invitation fixes these selections. It does not grant active service access.", "small muted")
            c.txt(left, footer + 39, "Shared rule changes still apply. To change the selection, end this invitation before issuing another.", "small muted")
        c.add('</g>')

    if "forward" in roles or "internet_egress" in roles:
        panel("forwarding", "Forwarding & LAN", 626 if joined else 568)
        c.txt(right, DETAIL_TOP + 31, "Authorized · observations pending" if joined else "Requested roles · not active", "small green" if joined else "small muted", "end")
        device_detail_subsection(c, DETAIL_HEADER_END, "Resources and relay links", "icon-topology")
        c.txt(left, 329, "Unknown · no current resource or link report" if joined else "Available after this device joins", "body amber" if joined else "body muted")
        c.txt(left, 366, "Authorization does not prove that a listener, transport or relay path is available.", "small muted")
        device_detail_subsection(c, 397, "LAN services provided", "icon-service")
        c.txt(left, 486, "No LAN service assigned to this gateway", "body muted")
        c.txt(left, 526, "Forwarding or internet egress does not automatically share a local network.", "small muted")
        if joined:
            c.txt(left, 574, "Create a LAN service after the device has reported an eligible local prefix.", "small muted")
        c.add('</g>')

    panel("identity", "Identity & actions", 996)
    device_detail_subsection(c, DETAIL_HEADER_END, "Device identity", "icon-node")
    for y, label, value in ((305, "Device ID" if bound else "Reserved device ID", device),
                            (341, "Roles" if joined else "Requested roles", " + ".join(roles)),
                            (377, "Platform", platform), (413, "Invitation", scene["invite"]),
                            (449, "Added using", ("sh script" if method == "control" else "QR code" if method == "qr" else "sh script" if method == "script" else "SSH · target new-host") + " · issued by control-a")):
        c.txt(left, y, label, "small muted")
        c.txt(value_x, y, value, "body mono" if y in (305, 413) else "body")
    device_detail_subsection(c, 475, "Joining & execution", "icon-events", "This device · this invitation")
    install_evidence = ("SSH executor confirmed installation" if joined else "SSH executor: target disk is full" if install_failed else "SSH disconnected before the result arrived") if method == "ssh" else "No installer output was reported to control-a"
    first_entry = ("QR invitation", "Consumed" if joined else "Ready to scan", "Claimed by this device" if joined else "Open the invitation in Loom on the intended device", "green" if joined else "muted") if method == "qr" else ("Installation", install, install_evidence, "green" if method == "ssh" and joined else "red" if install_failed else "muted")
    entries = (first_entry,
               ("Device key", "Bound" if bound else "Not bound", "Key accepted by control-a" if bound else "No claim received; no device key registered", "green" if bound else "muted"),
               ("Joining", "Completed" if joined else "1 / 2 signatures" if method == "control" else "Pending", "Majority certificate verified" if joined and method == "control" else "Device authorization verified" if joined else "Both roles wait for the member certificate" if method == "control" else "Invitation issued; no active device authorization", "green" if joined else "amber"),
               ("Runtime", runtime, "Device report: configured runtime process exited" if runtime_failed else "No current runtime report", "red" if runtime_failed else "amber"))
    for index, (label, value, evidence, tone) in enumerate(entries):
        y = 556 + index * 65
        c.add(f'<g data-ui="join-result-row" data-fact="{label.lower().replace(" ", "-")}" data-state="{escape(value.lower())}">')
        c.txt(left, y, label, "body")
        c.txt(value_x, y, value, "body " + tone)
        c.txt(value_x, y + 24, evidence, "small muted")
        c.line(DETAIL_X, y + 42, DETAIL_EDGE, y + 42, kind="table-rule")
        c.add('</g>')
    device_detail_subsection(c, 814, "Device actions" if joined else "Joining actions", "icon-lock")
    recovery(895)
    c.add('</g></g></g>')
    return c


def device_detail() -> Canvas:
    c = current_device_detail()
    parts = c.layout_parts()
    c.parts = ['<g id="detail-context-current" class="detail-context">', *parts, '</g>']
    c.body_start = None
    css = [".detail-context { display:none; } #detail-context-current { display:inline; }",
           "svg:has(.join-detail-target:target) #detail-context-current { display:none; }"]
    for context, method, state in JOIN_DETAIL_VIEWS:
        view = join_device_detail(context, method, state)
        css.append(f"svg:has(.join-detail-target-{context}:target) #detail-context-{context} {{ display:inline; }}")
        c.add(f'<g id="detail-context-{context}" class="detail-context" data-scene="{context}">')
        c.parts.extend(view.layout_parts())
        c.add('</g>')
    c.add('<style><![CDATA[' + "\n".join(css) + ']]></style>')
    return c


def device_rejoin() -> Canvas:
    c = Canvas("device-rejoin", "Re-add access device", "Replace the lost identity of demo-phone-f with a new access invitation.",
               "devices / demo-phone-f / re-add", "nodes", height=1072, content_x=FLOW_LEFT, show_status=False)
    c.txt(353, 218, "Old identity · demo-phone-f", "body")
    c.txt(1233, 218, "Review · nothing changed yet", "small amber", "end")
    c.txt(353, 248, "If the device still has its identity, reconnect or resume its existing join.", "small muted")
    c.txt(353, 298, "New device name", "body")
    flow_input(c, 353, 310, 880, "Android phone")
    c.txt(353, 385, "Role", "small muted")
    c.txt(561, 385, "access only · QR invitation", "body")
    c.txt(353, 420, "New identity", "small muted")
    c.txt(561, 420, "New device ID on issue; new key on the device", "body")
    c.txt(353, 453, "The client identifies its platform when it claims the invitation.", "small muted")
    end = policy_picker(c, 508, ("demo-policy",), device="demo-phone-replacement")
    settings_y = end + 32
    c.line(353, settings_y, 1233, settings_y)
    c.add('<g data-ui="invitation-settings" aria-expanded="false">')
    c.txt(353, settings_y + 32, "›", "section muted")
    c.txt(378, settings_y + 31, "Invitation settings", "body")
    c.txt(1233, settings_y + 31, "24 hours · demo-control-a", "small muted", "end")
    c.add('</g>')
    c.line(353, settings_y + 68, 1233, settings_y + 68)
    c.icon("icon-lock", 353, settings_y + 97, 20)
    c.txt(385, settings_y + 114, "The old identity will be permanently deleted", "body red")
    c.txt(353, settings_y + 147, "Delete the old identity locally, then issue the reviewed invitation for a new device ID.", "small")
    c.txt(353, settings_y + 174, "If issue fails, the old identity stays deleted. Retry the same request to issue the replacement.", "small muted")
    c.txt(353, settings_y + 201, "Peer revocation is checked separately. The new device's authorization and runtime need readback.", "small muted")
    c.txt(353, settings_y + 228, "The new QR appears after deletion and issue succeed locally. Reusing a name cannot restore the old ID.", "small muted")
    c.add('<g data-ui="submit-rejoin" data-submit-scope="policy-ids">')
    flow_actions(c, settings_y + 270, "Delete old identity and issue QR", primary_w=310, destructive=True,
                 meta="1 policy · 1 service")
    c.add('</g>')
    c.fit_height(settings_y + 365)
    return c


def invitation_facts(c: Canvas, y: int, fields: tuple[tuple[str, str, str], ...]) -> None:
    width = FLOW_WIDTH // len(fields)
    for index, (label, value, style) in enumerate(fields):
        x = FLOW_LEFT + index * width
        c.txt(x, y, label, "small muted")
        c.txt(x, y + 25, value, style)


def waiting_for_device(c: Canvas, y: int) -> int:
    flow_section(c, y, "Joining status", "icon-events", "Waiting for the device", tone="amber")
    c.txt(FLOW_LEFT, y + 76, "No join request has reached control-a. The device is awaiting authorization.", "body")
    return y + 104


def open_join_details(c: Canvas, method: str, context: str, y: int, *, retry: bool = False, primary: bool = True) -> None:
    scene = JOIN_SCENES[method]
    c.line(FLOW_X, y, FLOW_EDGE, y, kind="section-rule")
    if retry:
        c.txt(FLOW_LEFT, y + 49, "Continue with the same invitation and device ID.", "small muted")
        c.add(f'<g data-ui="delivery-action" data-action="resume-existing" data-invite="{scene["invite"]}" data-device="{scene["device"]}">')
        c.button(745, y + 22, 254, "Check target and continue", True, height=42)
        c.add('</g>')
    else:
        c.txt(FLOW_LEFT, y + 49, "You can close this page and return from Nodes.", "small muted")
    c.add(f'<a href="02-nodes-detail.svg#detail-{context}-overview" data-ui="open-device" data-route="/devices/{scene["device"]}" data-device="{scene["device"]}">')
    c.button(FLOW_RIGHT - 218, y + 22, 218, "Open device details", primary and not retry, height=42)
    c.add('</a>')


def join_delivery(method: str = "qr") -> Canvas:
    scene = JOIN_SCENES[method]
    title = "Scan to add " + scene["name"] if method == "qr" else "Install " + scene["name"]
    subtitle = ("Use this invitation on the device you are adding."
                if method == "qr" else "Run this invitation's install command on the target device.")
    c = flow_canvas("add-" + method + "-delivery", title, subtitle,
                    "devices / add / " + ("QR code" if method == "qr" else "install command"))
    c.role = "group"
    join_scope(c, method, "open")
    if method == "qr":
        flow_section(c, FLOW_TOP, "QR invitation", "icon-qr", INVITATION_EXPIRY)
        c.add('<g data-ui="invitation-qr" data-payload="illustration-only">')
        c.rect(FLOW_LEFT, 250, 212, 212, "#FFFFFF", "#D8E0DA", 8)
        c.icon("icon-qr", 383, 280, 152, "nav-active")
        c.add('</g>')
        c.txt(613, 288, "Scan in Loom", "section")
        c.txt(613, 318, "Open Loom on the intended device and scan this code.", "body")
        c.txt(613, 344, "To import the invitation, download the file and open it in Loom.", "small muted")
        c.add(f'<g data-ui="delivery-action" data-invite="{scene["invite"]}" data-action="download-existing">')
        c.button(613, 366, 219, "Download invitation file")
        c.add('</g>')
        c.txt(613, 435, "This code can be reopened while the invitation is valid and unused.", "small muted")
        flow_section(c, 486, "Invitation details", "icon-node", "Issued by control-a")
        invitation_facts(c, 555, (
            ("Device ID", scene["device"], "body mono"),
            ("Requested role", "Access only", "body"),
            ("Platform", "Awaiting identification", "body"),
        ))
        grants_end = invited_policies(c, 608, method, "Policy selection fixed at issuance")
        c.line(FLOW_X, grants_end, FLOW_EDGE, grants_end, kind="table-rule")
        c.txt(FLOW_LEFT, grants_end + 26, "Shared rule updates apply to the invited policies before the device joins.", "small muted")
        joining_y = grants_end + 49
    else:
        # Synthetic manifest digest and nonfunctional Invite, never release material.
        # The protected page fixes the verified digest before public download.
        installer_digest = "0123456789abcdef" * 4
        installer_url = f"https://download.example/{installer_digest}/demo-install.sh"
        command_lines = [
            "(",
            "  set -eu",
            "  umask 077",
            "  loom_install_dir=$(mktemp -d)",
            "  trap 'rm -rf -- \"$loom_install_dir\"' 0",
            "  trap 'exit 1' 1 2 15",
            "  curl --fail --silent --show-error --proto '=https' \\",
            f"    '{installer_url}' \\",
            '    -o "$loom_install_dir/installer.sh"',
            "  printf '%s  %s\\n' \\",
            f"    '{installer_digest}' \\",
            '    "$loom_install_dir/installer.sh" | sha256sum --check --status -',
            '  sh "$loom_install_dir/installer.sh" --invite-stdin <<\'LOOM_DEMO_INVITE\'',
            "demo-invite-payload",
            "LOOM_DEMO_INVITE",
            ")",
        ]
        command = "\n".join(command_lines) + "\n"
        # Character references preserve shell newlines through XML attribute parsing.
        command_attr = escape(command, {'"': '&quot;'}).replace("\n", "&#10;")
        flow_section(c, FLOW_TOP, "Install command", "icon-terminal", INVITATION_EXPIRY)
        c.txt(FLOW_LEFT, 269, f"Paste this block once in a root shell on {scene['name']}.", "body")
        c.add(f'<g data-ui="script-action" data-action="copy-command" data-invite="{scene["invite"]}" data-copy-value="{command_attr}">')
        c.button(FLOW_RIGHT - 192, 243, 192, "Copy command", True, height=42)
        c.add('</g>')
        command_y = 305
        command_height = len(command_lines) * 21 + 30
        c.add(f'<g data-ui="script-command" data-invite="{scene["invite"]}" data-device="{scene["device"]}" data-installer-url="{installer_url}" data-installer-digest="{installer_digest}" data-digest-source="verified-release-manifest" data-payload="illustration-only" data-command="{command_attr}">')
        c.rect(FLOW_LEFT, command_y, FLOW_WIDTH, command_height, "#F3F6F4", PANEL_BORDER, 6)
        for index, line in enumerate(command_lines):
            c.add(f'<text x="{FLOW_LEFT + 22}" y="{command_y + 26 + index * 21}" class="ui small mono" xml:space="preserve" data-ui="script-command-line">{escape(line)}</text>')
        c.add('</g>')
        command_end = command_y + command_height
        c.txt(FLOW_LEFT, command_end + 28, "This command contains the invitation and may be saved in your terminal history.", "small amber")
        c.txt(FLOW_LEFT, command_end + 53, "The command verifies the installer digest before execution. The installer checks the platform and existing identity.", "small muted")
        details_y = command_end + 78
        flow_section(c, details_y, "Invitation details", "icon-node", "Issued by control-a")
        invitation_facts(c, details_y + 69, (
            ("Device ID", scene["device"], "body mono"),
            ("Requested roles", " + ".join(scene["roles"]), "body"),
            ("Platform", "Awaiting identification", "body"),
        ))
        joining_y = details_y + 122
    actions_y = waiting_for_device(c, joining_y)
    open_join_details(c, method, method + "-waiting", actions_y, primary=method != "script")
    c.add('</g>')
    flow_surface(c, actions_y + 88)
    return c


def ssh_result_view(result: str) -> Canvas:
    scene = JOIN_SCENES["ssh"]
    succeeded = result == "completed"
    failed = result == "failed"
    tone = "green" if succeeded else "red" if failed else "amber"
    status = "Installation completed" if succeeded else "Installation failed" if failed else "Installation not confirmed"
    c = flow_canvas("add-ssh-result", "SSH result · " + scene["name"],
                    "Review the installation and the device's joining results.",
                    "devices / add / SSH result")
    c.role = "group"
    join_scope(c, "ssh", "completed" if succeeded else "open")
    c.add(f'<g data-ui="ssh-execution" data-result="{result}" data-retry="same-invitation">')
    host, port, user = SSH_TARGET
    flow_section(c, FLOW_TOP, "SSH execution", "icon-terminal", f"{user}@{host}:{port}")
    c.txt(FLOW_LEFT, 260, status, "section " + tone)
    c.txt(FLOW_LEFT, 290, {
        "completed": "The SSH executor at control-a confirmed installation on the target.",
        "failed": "The target disk was full before installation. Free space, then check the connection and continue.",
        "unconfirmed": "The connection closed before the execution result arrived. Check the target before continuing.",
    }[result], "body muted")

    flow_section(c, 316, "Invitation details", "icon-node", "Consumed" if succeeded else INVITATION_EXPIRY)
    invitation_facts(c, 385, (
        ("Device ID", scene["device"], "body mono"),
        ("Requested roles", " + ".join(scene["roles"]), "body"),
        ("Platform", "Linux / amd64 · identified on target", "body"),
    ))
    c.txt(FLOW_LEFT, 446, "Invitation · " + scene["invite"], "small mono muted")

    flow_section(c, 470, "Execution and joining readback", "icon-events")
    for x, label in ((FLOW_LEFT, "Readback"), (619, "Evidence"), (FLOW_RIGHT, "Result")):
        c.txt(x, 538, label, "column-label muted", "end" if x == FLOW_RIGHT else "start")
    facts = (("Installation", "Completed" if succeeded else "Failed" if failed else "Unknown", "SSH executor confirmed completion" if succeeded else "SSH executor: target disk is full" if failed else "No execution result received", tone),
             ("Device key", "Bound" if succeeded else "Not bound", "Claim accepted by control-a" if succeeded else "No claim received by control-a", "green" if succeeded else "muted"),
             ("Joining", "Completed" if succeeded else "Pending", "Device authorization verified" if succeeded else "Invitation issued · awaiting device authorization", "green" if succeeded else "muted"),
             ("Runtime", "Unknown", "No current runtime report", "amber"))
    for index, (label, value, evidence, color) in enumerate(facts):
        y = 554 + index * 48
        c.line(FLOW_X, y, FLOW_EDGE, y, kind="table-rule")
        c.txt(FLOW_LEFT, y + 29, label, "body")
        c.txt(619, y + 29, evidence, "small muted")
        c.txt(FLOW_RIGHT, y + 29, value, "small " + color, "end")
    actions_y = invited_policies(c, 554 + len(facts) * 48, "ssh", "Authorized" if succeeded else "Awaiting authorization",
                                 tone="green" if succeeded else "muted")
    context = "ssh-joined" if succeeded else "ssh-" + result
    open_join_details(c, "ssh", context, actions_y, retry=not succeeded)
    c.add('</g></g>')
    flow_surface(c, actions_y + 88)
    return c


def ssh_result() -> Canvas:
    c = ssh_result_view("completed")
    parts = c.layout_parts()
    c.parts = ['<g id="ssh-result-completed" class="ssh-result-scene">', *parts, '</g>']
    c.body_start = None
    css = [".ssh-result-scene { display:none; } #ssh-result-completed { display:inline; }",
           "svg:has(.ssh-result-target:target) #ssh-result-completed { display:none; }"]
    for result in ("failed", "unconfirmed"):
        css.append(f"svg:has(#ssh-{result}:target) #ssh-result-{result} {{ display:inline; }}")
        c.add(f'<g id="ssh-{result}" class="ssh-result-target"/>')
        c.add(f'<g id="ssh-result-{result}" class="ssh-result-scene">')
        c.parts.extend(ssh_result_view(result).layout_parts())
        c.add('</g>')
    c.add('<style><![CDATA[' + "\n".join(css) + ']]></style>')
    return c


ADMINISTRATION_SECTIONS = (
    ("controls", "Control nodes", "Membership and sync", "09-administration.svg"),
    ("administrators", "Administrators", "Browser access", "09-administration-administrators.svg"),
    ("certificates", "Web certificates", "HTTPS identity", "09-administration-certificates.svg"),
    ("configuration", "Configuration state", "Effective values and conflicts", "09-administration-configuration.svg"),
)
ADMIN_X, ADMIN_LEFT, ADMIN_RIGHT, ADMIN_TOP = 304, 328, REPORT_RIGHT, 200
ADMIN_WIDTH = WORKSPACE_RIGHT_EDGE - ADMIN_X


def administration_action(c: Canvas, x: int, y: int, width: int, label: str, href: str, *, primary: bool = False, action: str = "") -> None:
    c.add(f'<a href="{escape(href)}" data-ui="administration-action" data-action="{escape(action or label)}">')
    if action == "revoke-exact-admin-leaf":
        c.add('<g data-ui="button">')
        c.rect(x, y, width, LIST_CONTROL_HEIGHT, "#B74E4E", "#B74E4E", 6)
        c.txt(x + width // 2, y + 22, label, "small white", "middle")
        c.add('</g>')
    else:
        c.button(x, y, width, label, primary, height=LIST_CONTROL_HEIGHT)
    c.add('</a>')


def administration_link(c: Canvas, x: int, y: int, label: str, href: str, *, anchor: str = "start") -> None:
    c.add(f'<a href="{escape(href)}" data-ui="administration-link">')
    c.txt(x, y, label, "small green", anchor)
    c.add('</a>')


def administration_section(c: Canvas, y: int, title: str, icon: str, note: str = "", *, tone: str = "muted") -> int:
    workspace_section(c, ADMIN_X, y, ADMIN_WIDTH, title, icon, note, tone=tone, first=y == ADMIN_TOP)
    return y + 42


def administration_header(c: Canvas, y: int, columns: tuple[tuple[int, str], ...]) -> int:
    return report_table_header(c, y, columns, x=ADMIN_X, edge=WORKSPACE_RIGHT_EDGE)


def administration_rule(c: Canvas, y: int) -> None:
    c.line(ADMIN_X, y, WORKSPACE_RIGHT_EDGE, y, kind="table-rule")


def administration_facts(c: Canvas, y: int, rows: tuple[tuple[str, str, str], ...]) -> int:
    for label, value, style in rows:
        c.txt(ADMIN_LEFT, y + 23, label, "small muted")
        c.txt(687, y + 23, value, style)
        y += TABLE_ROW_HEIGHT
        administration_rule(c, y)
    return y


def administration_notice(c: Canvas, y: int, title: str, detail: str, *, tone: str = "amber") -> int:
    fill, accent = {"amber": ("#FFF8EC", "#D2A45B"), "green": ("#EFF8F2", "#31936B"), "red": ("#FCF2F1", "#B74E4E")}[tone]
    width = ADMIN_RIGHT - ADMIN_LEFT
    c.rect(ADMIN_LEFT, y, width, 60, fill, "none", 4)
    c.rect(ADMIN_LEFT, y, 3, 60, accent, "none", 1)
    c.txt(ADMIN_LEFT + 16, y + 23, title, "body " + tone)
    c.txt(ADMIN_LEFT + 16, y + 44, detail, "small")
    return y + 60


def administration_page(section: str, states: tuple[str, ...], draw) -> Canvas:
    c = Canvas("administration-" + section, "Administration",
               "Manage control nodes, administrator access, certificates and configuration.",
               "control / management", "administration", show_status=False, heading_baselines=WORKSPACE_HEADING)
    c.role = "group"
    rail_end = ADMIN_TOP + 300
    workspace_surface(c, WORKSPACE_X, ADMIN_TOP, ADMIN_X - WORKSPACE_X - 24, rail_end - ADMIN_TOP, sidebar=True)
    for index, (key, title, caption, filename) in enumerate(ADMINISTRATION_SECTIONS):
        y = ADMIN_TOP + 13 + index * 52
        c.add(f'<a href="{filename}" data-ui="administration-navigation" data-section="{key}" aria-current="{"page" if key == section else "false"}">')
        c.rect(25, y, 254, 52, SELECTED_BG if key == section else "transparent", "none", 0)
        if key == section:
            c.rect(25, y, 3, 52, ROUTE_BLUE, "none", 0)
        c.txt(48, y + 21, title, "body tab-current" if key == section else "body")
        c.txt(48, y + 40, caption, "small muted")
        c.add('</a>')
    c.line(48, rail_end - 63, 256, rail_end - 63)
    c.txt(48, rail_end - 39, "Local authenticated view", "small")
    c.txt(48, rail_end - 19, "Peer readbacks may differ.", "small muted")
    css = [".administration-scene { display:none; } #administration-overview { display:inline; }",
           "svg:has(.administration-target:target) #administration-overview { display:none; }", "a { cursor:pointer; }"]
    bottom = rail_end
    for state in states:
        c.add(f'<g id="{state}" class="administration-target" display="none"/>')
        c.add(f'<g id="administration-{state}" class="administration-scene" data-ui="administration-scene" data-scene="{state}">')
        surface = len(c.parts)
        scene_end = draw(c, state)
        workspace_surface(c, ADMIN_X, ADMIN_TOP, ADMIN_WIDTH, scene_end - ADMIN_TOP, before=surface)
        c.add('</g>')
        css.append(f"svg:has(#{state}:target) #administration-{state} {{ display:inline; }}")
        bottom = max(bottom, scene_end)
    c.add('<style><![CDATA[' + "\n".join(css) + ']]></style>')
    c.fit_height(bottom + 24)
    return c


def administration_controls_draw(c: Canvas, state: str) -> int:
    y = administration_section(c, ADMIN_TOP, "Control nodes", "icon-node", "Membership chain verified here", tone="green")
    c.txt(ADMIN_LEFT, y + 34, "2 current members · 1 node joining", "body")
    administration_action(c, ADMIN_RIGHT - 160, y + 12, 160, "+ Add node", "02-nodes-add-ssh.svg")
    top = administration_header(c, y + 60, (
        (ADMIN_LEFT, "Control node"), (700, "Membership"), (1070, "Configuration received"),
    ))
    rows = (
        ("demo-control-a", "This connection", "Can sign ordinary changes", "Current local view", "Read directly from this control", "green"),
        ("demo-control-b", "Authenticated peer", "Qualification unchanged", "Unknown", "No fresh receipt evidence", "amber"),
    )
    for index, (node, note, qualification, received, evidence, tone) in enumerate(rows):
        c.add(f'<g data-ui="control-member" data-control="{node}" data-membership="member">')
        if index == 1 and state == "sync":
            c.rect(ADMIN_X + 1, top, ADMIN_WIDTH - 2, TABLE_DETAIL_ROW_HEIGHT, SELECTED_BG, "none", 0)
            c.rect(ADMIN_X + 1, top, 3, TABLE_DETAIL_ROW_HEIGHT, ROUTE_BLUE, "none", 0)
        for x, first, second, cls in ((ADMIN_LEFT, node, note, "body mono"), (700, "Member", qualification, "body"), (1070, received, evidence, "body " + tone)):
            c.txt(x, top + 22, first, cls)
            c.txt(x, top + 41, second, "small muted")
        administration_link(c, ADMIN_RIGHT, top + 33, "Details" if index == 1 else "Sources", "#sync", anchor="end")
        top += TABLE_DETAIL_ROW_HEIGHT
        administration_rule(c, top)
        c.add('</g>')
    if state == "sync":
        y = administration_section(c, top, "Verified issuer sequences", "icon-signed", "Known to demo-control-a")
        top = administration_header(c, y, ((ADMIN_LEFT, "Issuer"), (700, "Verified through"), (1070, "Received at peer")))
        for issuer, sequence in (("demo-control-a", "24"), ("demo-control-b", "18")):
            c.txt(ADMIN_LEFT, top + 23, issuer, "body mono")
            c.txt(700, top + 23, "Sequence " + sequence, "body mono")
            c.txt(1070, top + 23, "Unknown · no fresh readback", "small amber")
            top += TABLE_ROW_HEIGHT
            administration_rule(c, top)
        c.txt(ADMIN_LEFT, top + 25, "Each sequence applies to its own issuer chain.", "small muted")
        administration_link(c, ADMIN_RIGHT, top + 25, "Hide details", "#overview", anchor="end")
        top += 42
    y = administration_section(c, top, "Joining", "icon-node", "1 of 2 required signatures", tone="amber")
    for x, title, detail, style in (
        (ADMIN_LEFT, "demo-control-c", "Requested roles · forward + control", "body mono"),
        (700, "Awaiting membership", "Roles pending activation", "body amber"),
        (1070, "Same proposal and round", "Membership majority required", "body"),
    ):
        c.txt(x, y + 22, title, style)
        c.txt(x, y + 41, detail, "small muted")
    administration_link(c, ADMIN_RIGHT, y + 41, "View joining details →", "02-nodes-detail.svg#detail-control-waiting-overview", anchor="end")
    administration_rule(c, y + TABLE_DETAIL_ROW_HEIGHT)
    c.txt(ADMIN_LEFT, y + 82, "A membership change needs signatures from both current members. Any current member can sign an ordinary change.", "small muted")
    return y + 102


CONFLICT_PROBE_URLS = ("https://work.example/health", "https://status.work.example/health")


def configuration_impact(c: Canvas, top: int) -> int:
    c.add('<g data-ui="conflict-impact" data-service="demo-work" data-control="demo-control-a" data-scope="known-local-references">')
    y = administration_section(c, top, "Affected references", "icon-path", "Known to demo-control-a · 1 device · 1 open invitation")
    c.txt(ADMIN_LEFT, y + 23, "Policy · demo-work-access → demo-work", "small mono")
    c.txt(ADMIN_RIGHT, y + 23, "As of 2030-01-01 00:00 UTC", "small muted numeric", "end")
    y += TABLE_ROW_HEIGHT
    administration_rule(c, y)
    c.add('<g data-ui="affected-device" data-device="demo-laptop" data-policy="demo-work-access">')
    c.txt(ADMIN_LEFT, y + 23, "Device", "small muted")
    c.txt(552, y + 23, "demo-laptop · demo-work-access", "small mono")
    c.txt(1080, y + 23, "Service access paused", "small amber")
    c.add('</g>')
    y += TABLE_ROW_HEIGHT
    administration_rule(c, y)
    c.add('<g data-ui="affected-invite" data-invite="demo-work-phone-invite" data-device="demo-work-phone" data-policy="demo-work-access">')
    c.txt(ADMIN_LEFT, y + 22, "Invitation", "small muted")
    c.txt(552, y + 22, "demo-work-phone-invite → demo-work-phone", "small mono")
    c.txt(1080, y + 22, "Claim paused", "small amber")
    c.txt(552, y + 41, "access · not bound · expires 2030-01-02 00:00 UTC", "small muted")
    c.add('</g>')
    y += TABLE_DETAIL_ROW_HEIGHT
    administration_rule(c, y)
    c.txt(ADMIN_LEFT, y + 25, "References on other controls are unknown.", "small muted")
    c.add('</g>')
    return y + 42


def configuration_sources(c: Canvas, top: int) -> int:
    y = administration_section(c, top, "Verified configuration sources", "icon-signed", "Independent issuer chains known to demo-control-a")
    top = administration_header(c, y, ((ADMIN_LEFT, "Issuer"), (700, "Verified through"), (1070, "Received at peer")))
    for issuer, sequence in (("demo-control-a", "24"), ("demo-control-b", "18")):
        c.txt(ADMIN_LEFT, top + 23, issuer, "body mono")
        c.txt(700, top + 23, "Sequence " + sequence, "body mono")
        c.txt(1070, top + 23, "Unknown · no current evidence", "small amber")
        top += TABLE_ROW_HEIGHT
        administration_rule(c, top)
    c.txt(ADMIN_LEFT, top + 25, "Each sequence applies to its own issuer chain. This view contains redacted values and references.", "small muted")
    administration_action(c, ADMIN_LEFT, top + 42, 160, "Back to objects", "#overview")
    return top + 98


def configuration_compare(c: Canvas, top: int, state: str) -> int:
    y = administration_section(c, top, "Compare Probe URLs", "icon-service", "Ordinary Service metadata")
    c.txt(ADMIN_LEFT, y + 24, "Choose which URL the service should use. Review the value and references before submitting.", "small muted")
    middle = ADMIN_X + ADMIN_WIDTH // 2
    c.line(middle, y + TABLE_ROW_HEIGHT, middle, y + 167)
    for x, letter, issuer, sequence, url in (
        (ADMIN_LEFT, "A", "demo-control-a", "21", CONFLICT_PROBE_URLS[0]),
        (middle + 24, "B", "demo-control-b", "18", CONFLICT_PROBE_URLS[1]),
    ):
        c.txt(x, y + 57, "Change " + letter, "body")
        c.txt(x + 104, y + 57, f"{issuer} · sequence {sequence}", "small muted")
        c.txt(x, y + 84, url, "body mono")
        c.txt(x, y + 104, f"Reference · demo-work-update-{letter.lower()}", "small mono muted")
        target = "review-" + letter.lower()
        administration_action(c, x, y + 117, 170, f"Use URL from {letter}", "#" + target, primary=state == target)
    top = y + 167
    if state == "changed":
        administration_rule(c, top)
        y = administration_notice(c, top + 16, "Configuration changed during review", "The resolution was rejected. Refresh the conflicting changes and review the final value again.", tone="red")
        administration_action(c, ADMIN_LEFT, y + 16, 174, "Refresh and review", "#compare", primary=True)
        return y + 72
    top = configuration_impact(c, top)
    if state == "compare":
        administration_rule(c, top)
        c.txt(ADMIN_LEFT, top + 25, "The service stays paused until a resolution is accepted.", "small muted")
        administration_link(c, ADMIN_RIGHT, top + 25, "Cancel review", "#overview", anchor="end")
        return top + 44
    y = administration_section(c, top, "Review resolution", "icon-signed", "Both conflicting facts are referenced")
    c.txt(ADMIN_LEFT, y + 25, "Final Probe URL · editable draft", "small muted")
    choice_b = state == "review-b"
    c.add('<g data-ui="conflict-final-value" data-target="demo-work" data-references="demo-work-update-a demo-work-update-b">')
    flow_input(c, ADMIN_LEFT, y + 35, ADMIN_RIGHT - ADMIN_LEFT, CONFLICT_PROBE_URLS[choice_b], height=LIST_CONTROL_HEIGHT)
    c.add('</g>')
    c.txt(ADMIN_LEFT, y + 96, "A newer conflict requires another review.", "small muted")
    administration_link(c, ADMIN_LEFT, y + 130, "Cancel", "#compare")
    administration_action(c, ADMIN_RIGHT - 180, y + 108, 180, "Save resolution", "#resolved-b" if choice_b else "#resolved-a",
                          primary=True, action="submit-conflict-resolution")
    return y + 164


def administration_configuration_draw(c: Canvas, state: str) -> int:
    resolved = state in ("resolved-a", "resolved-b")
    y = administration_section(c, ADMIN_TOP, "Configuration state", "icon-service", "Current projection on demo-control-a")
    search_width = 356
    search_control(c, ADMIN_LEFT, y + 14, search_width, "Find a service, policy or device", height=LIST_CONTROL_HEIGHT)
    x = ADMIN_LEFT + search_width + LIST_CONTROL_GAP
    administration_action(c, x, y + 14, 136, "All objects · 5", "#" + state if resolved else "#overview")
    if resolved:
        c.txt(x + 136 + LIST_CONTROL_GAP, y + 36, "No conflicts here", "small green")
        c.txt(ADMIN_RIGHT, y + 36, "Resolution accepted · sequence 25", "small muted", "end")
    else:
        administration_action(c, x + 136 + LIST_CONTROL_GAP, y + 14, 124, "Conflicts · 1", "#compare")
        administration_link(c, ADMIN_RIGHT, y + 36, "Configuration sources", "#sources", anchor="end")
    top = y + 64
    if state == "sources":
        return configuration_sources(c, top)
    top = administration_header(c, top, ((ADMIN_LEFT, "Object"), (697, "Current result"), (1070, "Effect")))
    c.add(f'<g data-ui="configuration-object" data-target="demo-work" data-result="{"effective" if resolved else "suspended"}">')
    c.rect(ADMIN_X + 1, top, ADMIN_WIDTH - 2, TABLE_DETAIL_ROW_HEIGHT, "#EFF8F2" if resolved else "#FFF8EC", "none", 0)
    c.txt(ADMIN_LEFT, top + 22, "demo-work", "body mono")
    c.txt(ADMIN_LEFT, top + 41, "Service · Probe URL metadata", "small muted")
    c.txt(697, top + 22, "Effective here" if resolved else "Suspended · conflicting changes", "body " + ("green" if resolved else "amber"))
    c.txt(697, top + 41, "Resolution accepted on control-a" if resolved else "Two changes need review", "small muted")
    c.txt(1070, top + 22, "Service projection restored" if resolved else "Service access paused", "body")
    c.txt(1070, top + 41, "Device application pending readback" if resolved else "Claim paused for affected invitations", "small muted")
    administration_link(c, ADMIN_RIGHT, top + 33, "View result" if resolved else "Resolve →", "#" + state if resolved else "#compare", anchor="end")
    top += TABLE_DETAIL_ROW_HEIGHT
    administration_rule(c, top)
    if state in ("compare", "review-a", "review-b", "changed"):
        bottom = configuration_compare(c, top, state)
        c.add('</g>')
        return bottom
    if resolved:
        y = administration_section(c, top, "Resolution accepted on control-a", "icon-signed", "Both original signed records are preserved", tone="green")
        top = administration_facts(c, y, (
            ("Final Probe URL", CONFLICT_PROBE_URLS[state == "resolved-b"], "body mono"),
            ("Other controls", "Unknown · no receipt evidence", "body amber"),
            ("Device application", "Unknown · waiting for a report using the updated view", "body amber"),
        ))
        c.txt(ADMIN_LEFT, top + 25, "Service reachability requires a runtime result.", "small muted")
        administration_link(c, ADMIN_RIGHT, top + 25, "View event history →", "08-events.svg", anchor="end")
        top += 42
    else:
        c.rect(ADMIN_X + 1, top, ADMIN_WIDTH - 2, 68, "#FFFCF6", "none", 0)
        c.txt(ADMIN_LEFT, top + 25, "Two controls changed the Probe URL independently.", "body")
        administration_link(c, ADMIN_LEFT, top + 49, "View signed sources", "#sources")
        administration_action(c, ADMIN_RIGHT - 166, top + 16, 166, "Compare changes", "#compare", primary=True)
        top += 68
    c.add('</g>')
    rows = (
        ("demo-video", "Internet Service · media.example", "Traffic scope available"),
        ("demo-phone-f", "Device · selected policy media-access", "Policy assignment effective here"),
        ("demo-link-wg", "NetworkLink · WG", "Explicit relay configured"),
        ("demo-office", "LAN Service · gateway relay-west", "LAN mapping configured"),
    )
    for target, detail, impact in rows:
        administration_rule(c, top)
        c.txt(ADMIN_LEFT, top + 22, target, "body mono")
        c.txt(ADMIN_LEFT, top + 41, detail, "small muted")
        c.txt(697, top + 33, "Effective here", "body green")
        c.txt(1070, top + 33, impact, "small")
        top += TABLE_DETAIL_ROW_HEIGHT
    administration_rule(c, top)
    c.txt(ADMIN_LEFT, top + 25, "The list shows effective values and pending conflicts on this control.", "small muted")
    if not resolved:
        administration_link(c, ADMIN_RIGHT, top + 25, "View event history →", "08-events.svg", anchor="end")
    return top + 44


def administration_admin_certificate(c: Canvas, top: int, state: str) -> int:
    administration_link(c, ADMIN_RIGHT, top - 15, "‹ All administrators", "#overview", anchor="end")
    y = administration_section(c, top, "Add an issued certificate" if state != "added" else "Certificate added",
                               "icon-signed", "Public leaf and chain")
    if state == "added":
        y = administration_notice(c, y + 16, "demo-admin-new is trusted on control-a",
                                  "Chain validation passed and the exact leaf was accepted here.", tone="green")
        administration_rule(c, y + 16)
        y = administration_facts(c, y + 16, (
            ("Certificate", "demo-admin-new · clientAuth", "body mono"),
            ("Expires (UTC)", "2030-12-31 00:00", "body"),
            ("control-a", "Trusted here · new leaf accepted", "body green"),
            ("control-b", "Unknown · no receipt evidence", "body amber"),
            ("Browser login and write", "Verification pending", "body amber"),
        ))
        c.txt(ADMIN_LEFT, y + 25, "Import the matching P12, then verify login, a management change and its readback.", "small muted")
        c.txt(ADMIN_LEFT, y + 45, "Keep the old identity through verification during a planned replacement.", "small muted")
        administration_action(c, ADMIN_LEFT, y + 62, 188, "View replacement steps", "#replace")
        return y + 118
    c.txt(ADMIN_LEFT, y + 23, "Public certificate and chain", "small muted")
    file_width = 950
    flow_input(c, ADMIN_LEFT, y + 33, file_width,
               "demo-admin-new-chain.pem" if state == "add" else "demo-untrusted-admin-chain.pem", height=LIST_CONTROL_HEIGHT)
    administration_action(c, ADMIN_LEFT + file_width + LIST_CONTROL_GAP, y + 33, ADMIN_RIGHT - ADMIN_LEFT - file_width - LIST_CONTROL_GAP,
                          "Choose another certificate", "#add")
    administration_rule(c, y + 85)
    c.add('<g data-ui="admin-public-certificate" data-private-key="excluded" data-leaf="demo-admin-new">')
    y = administration_facts(c, y + 85, (
        ("Identity", "demo-admin-new", "body mono"),
        ("Purpose", "clientAuth · administrator browser identity", "body"),
        ("Expires (UTC)", "2030-12-31 00:00", "body"),
        ("Fingerprint", "demo-admin-new-fingerprint · SHA-256", "body mono"),
    ))
    c.add('</g>')
    if state == "invalid":
        y = administration_notice(c, y + 16, "Certificate chain could not be verified",
                                  "Access remains unchanged. Choose a certificate issued by the configured administrator authority.", tone="red")
        administration_action(c, ADMIN_RIGHT - 220, y + 16, 220, "Choose a valid certificate", "#add", primary=True)
    else:
        y = administration_notice(c, y + 16, "Certificate checks passed · trust pending",
                                  "Chain, intended use and validity were checked against the configured administrator authority.", tone="green")
        c.txt(ADMIN_LEFT, y + 39, "Trust this exact certificate for full administration. Peers apply the change after receipt.", "small muted")
        administration_action(c, ADMIN_RIGHT - 188, y + 16, 188, "Trust certificate", "#added", primary=True, action="trust-validated-admin-leaf")
    administration_link(c, ADMIN_LEFT, y + 77, "View local issuance steps →", "#replace")
    administration_link(c, ADMIN_RIGHT, y + 77, "Cancel", "#overview", anchor="end")
    return y + 97


def administration_administrators_draw(c: Canvas, state: str) -> int:
    y = administration_section(c, ADMIN_TOP, "Administrators", "icon-lock", "Browser access")
    c.txt(ADMIN_LEFT, y + 34, "Manage the exact certificates trusted for administration.", "body")
    if state in ("add", "invalid", "added"):
        return administration_admin_certificate(c, y + 60, state)
    administration_action(c, ADMIN_RIGHT - 174, y + 12, 174, "+ Add certificate", "#add", primary=True)
    revoked = state == "revoked"
    top = administration_header(c, y + 60, (
        (ADMIN_LEFT, "Administrator · 3 identities"), (733, "Expires (UTC)"), (1060, "Access on this control"),
    ))
    rows = (
        ("demo-admin-primary", "Current browser identity", "2030-12-31 00:00", "Trusted", "green"),
        ("demo-admin-backup", "Additional administrator", "2030-06-30 00:00", "Revoked" if revoked else "Trusted", "red" if revoked else "green"),
        ("demo-admin-retired", "Previous certificate", "2029-12-31 00:00", "Revoked · expired", "muted"),
    )
    for index, (identity, note, expiry, status, tone) in enumerate(rows):
        c.add(f'<g data-ui="administrator" data-leaf="{identity}" data-access="{status.lower()}">')
        if index == 1:
            c.rect(ADMIN_X + 1, top, ADMIN_WIDTH - 2, TABLE_DETAIL_ROW_HEIGHT, SELECTED_BG, "none", 0)
            c.rect(ADMIN_X + 1, top, 3, TABLE_DETAIL_ROW_HEIGHT, ROUTE_BLUE, "none", 0)
        c.txt(ADMIN_LEFT, top + 22, identity, "body mono")
        c.txt(ADMIN_LEFT, top + 41, note, "small muted")
        c.txt(733, top + 33, expiry, "body numeric")
        c.txt(1060, top + 33, status, "body " + tone)
        if index == 1:
            administration_link(c, ADMIN_RIGHT, top + 33, "Details", "#revoked" if revoked else "#overview", anchor="end")
        top += TABLE_DETAIL_ROW_HEIGHT
        administration_rule(c, top)
        c.add('</g>')
    if state == "replace":
        y = administration_section(c, top, "Replace an administrator certificate", "icon-signed", "Local issuance")
        for title, detail in (
            ("1. Generate on the control", "Use the protected local issuance command to create a new key, certificate and admin.p12."),
            ("2. Retrieve and import", "Manually retrieve admin.p12 and its separate password file. Import the package on the admin device."),
            ("3. Trust and verify the new identity", "Add the issued public certificate. Verify browser login, a management change and its readback."),
        ):
            c.txt(ADMIN_LEFT, y + 22, title, "body")
            c.txt(ADMIN_LEFT, y + 41, detail, "small muted")
            y += TABLE_DETAIL_ROW_HEIGHT
            administration_rule(c, y)
        c.txt(ADMIN_LEFT, y + 25, "Revoke the old leaf after verification. Revoke a lost or compromised leaf immediately.", "small muted")
        c.txt(ADMIN_LEFT, y + 45, "Trust and revocation apply to the public leaf. Keep the key, package and password in the protected operator channel.", "small muted")
        administration_action(c, ADMIN_LEFT, y + 62, 184, "Add issued certificate", "#add", primary=True)
        administration_action(c, ADMIN_LEFT + 184 + LIST_CONTROL_GAP, y + 62, 184, "Revoke old certificate", "#revoke")
        return y + 118
    if state == "revoke":
        y = administration_section(c, top, "Revoke demo-admin-backup?", "icon-lock", "Exact certificate", tone="red")
        y = administration_facts(c, y, (
            ("Fingerprint", "demo-admin-backup-fingerprint · SHA-256", "body mono"),
            ("Current browser identity", "demo-admin-primary", "body mono"),
        ))
        y = administration_notice(c, y + 16, "Access for this leaf will be revoked",
                                  "This control rejects the leaf and closes its management connections after accepting the change. Check peer enforcement separately.")
        administration_link(c, ADMIN_LEFT, y + 38, "Cancel", "#overview")
        administration_action(c, ADMIN_RIGHT - 184, y + 16, 184, "Revoke certificate", "#revoked",
                              primary=True, action="revoke-exact-admin-leaf")
        return y + 72
    if revoked:
        y = administration_section(c, top, "Revocation result", "icon-signed", "demo-admin-backup")
        y = administration_notice(c, y + 16, "Revoked on control-a",
                                  "New requests are rejected here and existing management connections for this leaf are closed.", tone="green")
        administration_rule(c, y + 16)
        y = administration_facts(c, y + 16, (
            ("demo-control-a", "Revocation applied · connections closed", "body green"),
            ("demo-control-b", "Unknown · no receipt evidence", "body amber"),
        ))
        c.txt(ADMIN_LEFT, y + 25, "A control that has yet to receive revocation may still accept this certificate.", "small muted")
        administration_action(c, ADMIN_LEFT, y + 42, 198, "Replacement instructions", "#replace")
        return y + 98
    y = administration_section(c, top, "Selected certificate", "icon-signed", "demo-admin-backup")
    y = administration_facts(c, y, (
        ("Fingerprint", "demo-admin-backup-fingerprint · SHA-256", "body mono"),
        ("demo-control-a", "Trusted here · full administration", "body green"),
        ("demo-control-b", "Unknown · no fresh readback", "body amber"),
    ))
    administration_action(c, ADMIN_LEFT, y + 16, 198, "Replacement instructions", "#replace")
    administration_action(c, ADMIN_LEFT + 198 + LIST_CONTROL_GAP, y + 16, 174, "Revoke certificate", "#revoke")
    administration_link(c, ADMIN_RIGHT, y + 38, "View website certificates →", "09-administration-certificates.svg", anchor="end")
    return y + 72


def administration_certificate_downloads(c: Canvas, top: int, renewed: bool) -> int:
    y = administration_section(c, top, "Public certificate files", "icon-release", "Authenticated download · public material only")
    y = administration_header(c, y, ((ADMIN_LEFT, "File type"), (687, "File and scope")))
    downloads = (
        ("Website certificate", "demo-control-a.crt", "Leaf for the serving control-a entry", "leaf"),
        ("Certificate chain", "demo-control-a-chain.pem", "Website leaf and public chain", "chain"),
        ("Website trust root", "demo-website-root.crt", "Public trust certificate for .loom", "root"),
    )
    for label, filename, detail, kind in downloads:
        c.add(f'<g data-ui="certificate-download" data-kind="{kind}" data-generation="{"renewed" if renewed else "current"}" data-audience="authenticated-admin" data-private-key="excluded">')
        c.txt(ADMIN_LEFT, y + 33, label, "body")
        c.txt(687, y + 22, filename, "body mono")
        c.txt(687, y + 41, detail, "small muted")
        c.add(f'<g data-ui="download-public-certificate" data-source="verified-{kind}">')
        c.button(ADMIN_RIGHT - 132, y + 10, 132, "Download", height=LIST_CONTROL_HEIGHT)
        c.add('</g></g>')
        y += TABLE_DETAIL_ROW_HEIGHT
        administration_rule(c, y)
    c.txt(ADMIN_LEFT, y + 25, "Get the initial trust root through an independently trusted delivery channel.", "small muted")
    c.txt(ADMIN_LEFT, y + 45, "Browser trust for .loom, administrator login and the localhost development certificate are managed separately.", "small muted")
    administration_link(c, ADMIN_RIGHT, y + 45, "‹ Certificate details", "#complete" if renewed else "#overview", anchor="end")
    return y + 66


def administration_certificate_prepare(c: Canvas, y: int, state: str) -> int:
    if state == "renewal":
        y = administration_facts(c, y, (
            ("Control / Web entry", "demo-control-a · demo-web-a-next", "body mono"),
            ("Website name", "control.loom · fixed for this entry", "body"),
        ))
        c.txt(ADMIN_LEFT, y + 25, "A new private key is generated and kept on control-a. Export the bound request to the offline issuer.", "small muted")
        c.txt(ADMIN_LEFT, y + 45, "The current certificate remains in service during preparation.", "small muted")
        administration_link(c, ADMIN_LEFT, y + 84, "Cancel preparation", "#overview")
        administration_action(c, ADMIN_RIGHT - 230, y + 62, 230, "Generate signing request", "#request",
                              primary=True, action="generate-bound-csr-on-owner")
        return y + 114
    y = administration_notice(c, y + 16, "Signing request is ready",
                              "Bound to control-a, its Web entry and current membership proof. The private key remains on control-a.", tone="green")
    c.txt(ADMIN_LEFT, y + 35, "demo-control-a-web-request.zip", "body mono")
    c.txt(ADMIN_LEFT, y + 55, "CSR, authenticated entry binding and membership proof", "small muted")
    c.add('<g data-ui="download-bound-csr" data-control="demo-control-a" data-entry="demo-web-a-next" data-private-key="excluded">')
    c.button(ADMIN_RIGHT - 216, y + 21, 216, "Download signing request", height=LIST_CONTROL_HEIGHT)
    c.add('</g>')
    y = administration_section(c, y + 76, "2. Sign the request offline", "icon-lock")
    c.txt(ADMIN_LEFT, y + 25, "Verify the request signature, member, key and entry before signing for control.loom.", "small muted")
    c.txt(ADMIN_LEFT, y + 45, "Return the signed chain and keep the website root key offline.", "small muted")
    c.txt(ADMIN_LEFT, y + 83, "The pending key and entry are recovered from protected local state when you return.", "small muted")
    administration_action(c, ADMIN_RIGHT - 230, y + 61, 230, "Import signed certificate", "#import", primary=True)
    return y + 113


def administration_certificate_import(c: Canvas, y: int, state: str) -> int:
    c.txt(ADMIN_LEFT, y + 23, "Signed certificate chain", "small muted")
    file_width = 982
    flow_input(c, ADMIN_LEFT, y + 33, file_width, "demo-control-a-signed-chain.pem", height=LIST_CONTROL_HEIGHT)
    administration_action(c, ADMIN_LEFT + file_width + LIST_CONTROL_GAP, y + 33, ADMIN_RIGHT - ADMIN_LEFT - file_width - LIST_CONTROL_GAP,
                          "Choose certificate file", "#import")
    administration_rule(c, y + 85)
    y = administration_facts(c, y + 85, (
        ("New certificate", "control.loom · expires 2031-01-01 00:00 UTC", "body"),
        ("Local signing request", "demo-web-a-next · demo-control-a", "body mono"),
    ))
    if state == "import-failed":
        y = administration_notice(c, y + 16, "Certificate does not match the pending private key",
                                  "The current entry is still serving. Import the chain signed for this request.", tone="red")
        administration_action(c, ADMIN_RIGHT - 190, y + 16, 190, "Choose another file", "#import", primary=True)
    elif state == "ready":
        y = administration_notice(c, y + 16, "Certificate and prepared entry checks passed",
                                  "Chain, name, use, validity and key match verified. TLS and Web preflight passed with SNI control.loom.", tone="green")
        c.txt(ADMIN_LEFT, y + 38, "Verify formal browser access before retiring the previous entry.", "small muted")
        administration_action(c, ADMIN_RIGHT - 210, y + 16, 210, "Activate new certificate", "#verify",
                              primary=True, action="activate-preflighted-web-entry")
    else:
        y = administration_notice(c, y + 16, "File selected · preflight pending",
                                  "Validate the certificate against this request, then check TLS and Web on the prepared entry.")
        administration_action(c, ADMIN_RIGHT - 210, y + 16, 210, "Validate and preflight", "#ready",
                              primary=True, action="validate-chain-and-preflight")
    return y + 72


def administration_certificate_readback(c: Canvas, y: int, state: str) -> int:
    done, failed = state == "complete", state == "activation-failed"
    if done:
        y = administration_notice(c, y + 16, "Renewal verified · new certificate is serving",
                                  "Formal browser access passed. The previous entry was drained and retired after verification.", tone="green")
    elif failed:
        y = administration_notice(c, y + 16, "New entry failed browser verification",
                                  "New connections to the failed entry are closed. The previous valid entry continues serving.", tone="red")
    else:
        y = administration_notice(c, y + 16, "New entry is serving · browser verification pending",
                                  "The previous valid entry remains in service while you verify the new entry.")
    administration_rule(c, y + 16)
    y = administration_facts(c, y + 16, (
        ("New entry", "Serving · browser verified" if done else "Draining · new connections closed" if failed else "Serving · browser check pending",
         "body green" if done else "body red" if failed else "body amber"),
        ("Previous entry", "Retired after browser verification" if done else "Serving · valid until 2030-01-25", "body"),
        ("Trust root", "Unchanged · existing browser trust applies", "body"),
    ))
    if done:
        c.txt(ADMIN_LEFT, y + 38, "The verified leaf fingerprint matches the new control-a entry. The peer readback is unknown.", "small muted")
        administration_action(c, ADMIN_RIGHT - 200, y + 16, 200, "Download current chain", "#downloads-renewed")
        return y + 72
    if failed:
        c.txt(ADMIN_LEFT, y + 38, "Check the new entry from the protected local CLI before preparing another attempt.", "small muted")
        administration_action(c, ADMIN_RIGHT - 184, y + 16, 184, "Review certificate", "#overview")
        return y + 72
    c.txt(ADMIN_LEFT, y + 25, "Use the control.loom TLS identity and authenticate in the target browser.", "small muted")
    c.txt(ADMIN_LEFT, y + 45, "Check that the browser readback identifies the new entry and its exact leaf fingerprint.", "small muted")
    administration_action(c, ADMIN_RIGHT - 246, y + 22, 246, "Verify new entry in browser", "#complete",
                          primary=True, action="browser-readback-new-web-entry")
    return y + 78


def administration_certificates_draw(c: Canvas, state: str) -> int:
    renewed = state in ("complete", "downloads-renewed")
    y = administration_section(c, ADMIN_TOP, "Web certificates", "icon-lock", "Website identity · control.loom")
    c.txt(ADMIN_LEFT, y + 34, "2 control nodes · 1 unknown" if renewed else "2 control nodes · 1 renewal reminder · 1 unknown", "body")
    c.txt(1120, y + 34, "As of 2030-01-01 00:00 UTC", "small muted numeric")
    administration_action(c, ADMIN_RIGHT - 176, y + 12, 176, "Download trust root", "#downloads-renewed" if renewed else "#downloads",
                          action="download-public-website-root")
    top = administration_header(c, y + 60, ((ADMIN_LEFT, "Control / entry"), (733, "Expires (UTC)"), (1060, "Current result")))
    for index, node in enumerate(("demo-control-a", "demo-control-b")):
        local = index == 0
        c.add(f'<g data-ui="web-certificate" data-control="{node}" data-readback="{"current" if local else "stale"}">')
        if local:
            c.rect(ADMIN_X + 1, top, ADMIN_WIDTH - 2, TABLE_DETAIL_ROW_HEIGHT, SELECTED_BG, "none", 0)
            c.rect(ADMIN_X + 1, top, 3, TABLE_DETAIL_ROW_HEIGHT, ROUTE_BLUE, "none", 0)
        c.txt(ADMIN_LEFT, top + 22, node, "body mono")
        c.txt(ADMIN_LEFT, top + 41, "Serving entry · control.loom" if local else "Authenticated peer readback is stale", "small muted")
        c.txt(733, top + 22, ("2031-01-01 00:00" if renewed else "2030-01-25 00:00") if local else "Unknown", "body numeric" if local else "body amber")
        c.txt(733, top + 41, ("365 days remaining" if renewed else "24 days remaining") if local else "No current expiry value", "small muted")
        c.txt(1060, top + 22, ("Valid · renewed" if renewed else "Renew soon") if local else "Needs fresh readback", "body " + ("green" if renewed and local else "amber"))
        c.txt(1060, top + 41, ("Serving readback verified" if renewed else "Current certificate remains in use") if local else "Expiry unknown", "small muted")
        top += TABLE_DETAIL_ROW_HEIGHT
        administration_rule(c, top)
        c.add('</g>')
    if state in ("downloads", "downloads-renewed"):
        return administration_certificate_downloads(c, top, renewed)
    if state == "overview":
        y = administration_section(c, top, "Serving certificate", "icon-signed", "demo-control-a")
        y = administration_facts(c, y, (
            ("Website name", "control.loom", "body mono"),
            ("Issuer", "demo-website-root", "body mono"),
            ("Fingerprint", "demo-web-current-fingerprint · SHA-256", "body mono"),
            ("Purpose", "HTTPS server · serverAuth · leaf certificate", "body"),
        ))
        administration_action(c, ADMIN_LEFT, y + 16, 176, "Download certificate", "#downloads", action="download-public-website-leaf")
        administration_action(c, ADMIN_LEFT + 176 + LIST_CONTROL_GAP, y + 16, 150, "Download chain", "#downloads", action="download-public-website-chain")
        administration_action(c, ADMIN_RIGHT - 184, y + 16, 184, "Prepare renewal", "#renewal", primary=True)
        y = administration_notice(c, y + 68, "Renew before 25 January",
                                  "Prepare a bound request, have it signed offline and import the signed chain while the current entry serves.")
        c.txt(ADMIN_LEFT, y + 27, "If the entry expires, use another valid control entry or the protected local CLI for recovery.", "small muted")
        return y + 47
    title = {
        "renewal": "1. Prepare a signing request", "request": "1. Signing request",
        "import": "3. Import signed certificate", "import-failed": "3. Import signed certificate", "ready": "3. Activate prepared entry",
        "verify": "4. Verify browser access", "activation-failed": "4. Browser verification failed", "complete": "4. Renewal complete",
    }[state]
    y = administration_section(c, top, title, "icon-signed", "Renewal on demo-control-a")
    if state in ("renewal", "request"):
        y = administration_certificate_prepare(c, y, state)
    elif state in ("import", "import-failed", "ready"):
        y = administration_certificate_import(c, y, state)
    else:
        y = administration_certificate_readback(c, y, state)
    administration_rule(c, y)
    c.txt(ADMIN_LEFT, y + 25, "Renewal applies to this control’s Web entry. Peer entries have independent results.", "small muted")
    administration_link(c, ADMIN_RIGHT, y + 25, "Certificate details", "#complete" if renewed else "#overview", anchor="end")
    return y + 44


# Numeric filename prefixes follow NAV order; Canvas names identify scenes.
PAGES = {
    "01-overview": overview,
    "02-nodes": nodes,
    "02-nodes-add-ssh": add_device,
    "02-nodes-add-script": lambda: add_device("script"),
    "02-nodes-add-qr": lambda: add_device("qr"),
    "02-nodes-detail": device_detail,
    "02-nodes-access-edit": device_access_edit,
    "02-nodes-access-result": operations,
    "02-nodes-rejoin": device_rejoin,
    "02-nodes-add-qr-delivery": join_delivery,
    "02-nodes-add-ssh-result": ssh_result,
    "02-nodes-add-script-delivery": lambda: join_delivery("script"),
    "02-nodes-lan-mapping": node_lan_mapping,
    "03-topology": topology,
    **{page: (lambda page=page: live_paths(page)) for page in LIVE_PATH_PROTOTYPES},
    "05-services": services,
    "05-services-lan": lambda: services(lan=True),
    "05-services-dns": services_dns,
    "06-policies": policies,
    "06-policies-new": new_policy,
    "06-policies-lan": lambda: policies(lan=True),
    "07-releases-linux": lambda: release_platform("linux"),
    "07-releases-android": lambda: release_platform("android"),
    "07-releases-windows": lambda: release_platform("windows"),
    "07-releases-deployments": deployments,
    "08-events": events,
    "09-administration": lambda: administration_page("controls", ("overview", "sync"), administration_controls_draw),
    "09-administration-administrators": lambda: administration_page("administrators", ("overview", "add", "invalid", "added", "replace", "revoke", "revoked"), administration_administrators_draw),
    "09-administration-certificates": lambda: administration_page("certificates", ("overview", "downloads", "downloads-renewed", "renewal", "request", "import", "import-failed", "ready", "verify", "activation-failed", "complete"), administration_certificates_draw),
    "09-administration-configuration": lambda: administration_page("configuration", ("overview", "compare", "review-a", "review-b", "changed", "resolved-a", "resolved-b", "sources"), administration_configuration_draw),
    "10-entry-guest": guest_entry,
}


def main() -> None:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for name, build in PAGES.items():
        target = OUTPUT / f"{name}.svg"
        target.write_text(build().render(), encoding="utf-8")
        ET.parse(target)
        print(target.relative_to(ROOT))


if __name__ == "__main__":
    main()
