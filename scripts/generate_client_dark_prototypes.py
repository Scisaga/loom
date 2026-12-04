#!/usr/bin/env python3
"""Render standalone dark examples from the editable Android and Windows scenes."""

import re
import xml.etree.ElementTree as ET
from pathlib import Path


CLIENT = Path(__file__).resolve().parents[1] / "assets/client"
SVG = "http://www.w3.org/2000/svg"
ET.register_namespace("", SVG)

# Light SVGs keep literal paints for vector editors. White surfaces and text
# on a primary action carry a role because they diverge in the dark theme.
# Untagged white belongs to fixed artwork such as the logo or camera preview.
PALETTE = {
    "canvas":       ("#FAF7F3", "#20232A"),
    "surface":      ("#FFFFFF", "#2B2E35"),
    "subtle":       ("#FCFAF7", "#252930"),
    "ink":          ("#242527", "#F1F2F5"),
    "muted":        ("#62646B", "#BDC0C8"),
    "accent":       ("#6061B6", "#AFB0F0"),
    "on_accent":    ("#FFFFFF", "#20213B"),
    "accent_ink":   ("#4D4E9B", "#D2D3FF"),
    "selected":     ("#EBEBF6", "#3B3D5C"),
    "outline":      ("#7C7F89", "#9396A0"),
    "divider":      ("#E3E3E7", "#484B53"),
    "neutral":      ("#F2F2F1", "#363941"),
    "inactive":     ("#696C72", "#AEB3BD"),
    "error":        ("#A13F3D", "#F2A49D"),
    "error_tint":   ("#F8EAE8", "#42302E"),
    "pending":      ("#8B641F", "#DABC81"),
    "brand_mark":   ("#764BA2", "#D3B6F3"),
}
LIGHT = {role: light for role, (light, _) in PALETTE.items()}
DARK_PAINT = {light: dark for light, dark in PALETTE.values() if light != "#FFFFFF"}
SAMPLES = {
    "android": ("connection-ready", "connection-connected-auto", "connection-connected-tablet", "profile-picker",
                "connection-profile-viewed", "configuration-policy-selected", "diagnostics-connected-tablet"),
    "windows": ("connected", "path-expanded", "service-policy-picker", "profiles-empty", "join-error", "profile-rename"),
}
CSS_PAINT = re.compile(r"(\b(?:fill|stroke|color)\s*:\s*)(#[0-9A-Fa-f]{6})\b")


def write_dark_examples(directory, scenes):
    links = {f"{scene}.svg": f"{scene}-dark.svg" for scene in scenes}
    for source, target in links.items():
        tree = ET.parse(directory / source)
        root = tree.getroot()
        root.set("data-theme", "dark")
        root.find(f"{{{SVG}}}title").text += "（深色模式）"
        for node in root.iter():
            for attr in ("fill", "stroke", "color"):
                paint = node.get(attr, "").upper()
                if paint in DARK_PAINT:
                    node.set(attr, DARK_PAINT[paint])
            if role := node.get("data-fill-role"):
                node.set("fill", PALETTE[role][1])
            if node.tag == f"{{{SVG}}}style" and node.text:
                node.text = CSS_PAINT.sub(lambda m: m[1] + DARK_PAINT.get(m[2].upper(), m[2]), node.text)
            if node.tag == f"{{{SVG}}}a" and node.get("href") in links:
                node.set("href", links[node.get("href")])
        (directory / target).write_text(ET.tostring(root, encoding="unicode") + "\n", encoding="utf-8")


if __name__ == "__main__":
    for platform, scenes in SAMPLES.items():
        write_dark_examples(CLIENT / platform, scenes)
