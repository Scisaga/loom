#!/usr/bin/env python3
"""Render editable SVGs of the Windows client at the native review viewport.

See docs/clients/prototype-review.md. The scene data is synthetic. Rendering
uses the fixed scene and canonical logo. Native screenshot baselines are
managed by the Win32 visual review.
"""

from pathlib import Path
import xml.etree.ElementTree as ET

from generate_client_dark_prototypes import LIGHT, SAMPLES, write_dark_examples


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "assets/client/windows"
NS = "http://www.w3.org/2000/svg"
ET.register_namespace("", NS)

WIDTH, HEIGHT = 876, 614
LEFT, RIGHT = 200, 852
CONTENT_WIDTH = RIGHT - LEFT
VIEWPORT_TOP = 36
VIEWPORT_HEIGHT = HEIGHT - VIEWPORT_TOP
CONTENT_BOTTOM_PADDING = 24
CONTROL_HEIGHT = 32
POLICY_FIELD_INSET = 1
POLICY_FIELD_HEIGHT = 29
PANEL_RADIUS = 12
CONTROL_RADIUS = 8
PANEL_HEADER_HEIGHT = 48
PANEL_INSET = 16
INNER_LEFT, INNER_RIGHT = LEFT + PANEL_INSET, RIGHT - PANEL_INSET
PROFILE_ROW_HEIGHT = 64
PROFILE_ROW_GAP = 8
ROUTE_HEIGHT = 112
ROUTE_NODE_CENTERS = tuple(LEFT + 56 + index * ((CONTENT_WIDTH - 112) // 3) for index in range(4))
RULE = 1
CANVAS = LIGHT["canvas"]
SURFACE = LIGHT["surface"]
INK = LIGHT["ink"]
MUTED = LIGHT["muted"]
LINE = LIGHT["divider"]
OUTLINE = LIGHT["outline"]
ACCENT = LIGHT["accent"]
SELECTED = LIGHT["selected"]
ERROR = LIGHT["error"]
DEMO_FIXED_EXIT = "demo-intl-exit"
DEMO_ACTIVE_POLICY = f"境外 API / 固定出口 {DEMO_FIXED_EXIT} ✓"
DEMO_PATHS = (
    ("WG 直达", "", "18.4 MiB", "680 KiB", "0 KiB"),
    ("Hy2 首跳", "demo-relay-a", "10.7 MiB", "420 KiB", "64 KiB"),
    ("WG 首跳", "demo-relay-b", "6.2 MiB", "160 KiB", "0 KiB"),
    ("Hy2 首跳", "demo-relay-c", "3.8 MiB", "88 KiB", "16 KiB"),
)
SCENES = (
    "connected", "service-policy-picker", "fixed-tun", "path-expanded", "profile-rename",
    "profiles-empty", "join-draft", "join-empty", "join-error", "viewport-bottom",
)


def element(parent, tag, **attrs):
    return ET.SubElement(parent, f"{{{NS}}}{tag}", {
        key.replace("_", "-"): str(value)
        for key, value in attrs.items() if value is not None
    })


def rect(parent, x, y, w, h, fill="none", stroke=None, radius=0, **attrs):
    return element(parent, "rect", x=x, y=y, width=w, height=h,
                   rx=radius or None, fill=fill, stroke=stroke,
                   data_fill_role="surface" if fill == SURFACE else None,
                   stroke_width=RULE if stroke else None, **attrs)


def line(parent, x1, y1, x2, y2, color=LINE, width=RULE, **attrs):
    return element(parent, "line", x1=x1, y1=y1, x2=x2, y2=y2,
                   stroke=color, stroke_width=width, **attrs)


def text(parent, x, y, value, size=12, color=INK, weight=400, anchor="start", **attrs):
    node = element(parent, "text", x=x, y=y, font_size=size, fill=color,
                   font_weight=weight, text_anchor=anchor,
                   dominant_baseline="central", **attrs)
    node.text = value
    return node


def path(parent, d, color=MUTED, width=1, **attrs):
    return element(parent, "path", d=d, fill="none", stroke=color,
                   stroke_width=width, stroke_linecap="round",
                   stroke_linejoin="round", **attrs)


def circle(parent, x, y, r, fill, **attrs):
    return element(parent, "circle", cx=x, cy=y, r=r, fill=fill, **attrs)


def button(parent, x, y, w, label, kind="secondary", *, height=CONTROL_HEIGHT):
    group = element(parent, "g", data_ui="button", data_state=kind)
    fill = {"primary": ACCENT, "disabled": LIGHT["neutral"]}.get(kind, SURFACE)
    border = {"primary": None, "disabled": LINE}.get(kind, OUTLINE)
    foreground = {"primary": LIGHT["on_accent"], "disabled": LIGHT["inactive"]}.get(kind, INK)
    rect(group, x, y, w, height, fill, border, CONTROL_RADIUS)
    text(group, x + w / 2, y + height / 2, label,
         color=foreground, weight=500, anchor="middle",
         data_fill_role="on_accent" if kind == "primary" else None)


def panel(parent, top, height, kind):
    group = element(parent, "g", data_ui="panel", data_kind=kind)
    rect(group, LEFT, top, CONTENT_WIDTH, height, SURFACE, radius=PANEL_RADIUS)
    return group


def panel_divider(parent, y):
    # Separators span the surface; only text and controls have a 16px inset.
    return line(parent, LEFT, y, RIGHT, y, data_ui="panel-divider")


def logo_definitions(defs, canonical):
    source_paths = list(canonical.iter(f"{{{NS}}}path"))
    element(defs, "path", id="loom-outline", d=source_paths[0].get("d"))
    element(defs, "path", id="petal-opening",
            d="M628 1040C520 945 535 790 628 660C721 790 736 945 628 1040Z")
    titlemark = element(defs, "symbol", id="loom-title-mark", viewBox="125 110 1005 1005")
    titlegroup = element(titlemark, "g", transform="translate(0 1254) scale(1 -1)")
    element(titlegroup, "use", href="#loom-outline", fill="#6D63BD")
    for angle in range(0, 360, 60):
        element(titlegroup, "use", href="#petal-opening", fill="#FFFFFF",
                transform=f"rotate({angle} 628 644)")
    gradient = element(defs, "linearGradient", id="brand-bg", x1=0, y1=0, x2=1, y2=1)
    element(gradient, "stop", offset="0", stop_color="#667EEA")
    element(gradient, "stop", offset="1", stop_color="#764BA2")
    tile = element(defs, "symbol", id="loom-tile-mark", viewBox="0 0 1254 1254")
    tilegroup = element(tile, "g", transform="translate(0 1254) scale(1 -1)")
    for source in source_paths:
        # Preserve the existing small Windows tile's flat cutout treatment.
        fill = "#7062C2" if source.get("fill") == "#5b6166" else "#FAFAF7"
        element(tilegroup, "path", d=source.get("d"), fill=fill)


def frame(root, scene):
    group = element(root, "g", data_ui="window-client-area")
    rect(group, 0, 0, WIDTH, HEIGHT, CANVAS)
    rect(group, 0, VIEWPORT_TOP, 176, VIEWPORT_HEIGHT, LIGHT["subtle"])
    rect(group, 0, 0, WIDTH, VIEWPORT_TOP, SURFACE)
    line(group, 0, VIEWPORT_TOP - 0.5, WIDTH, VIEWPORT_TOP - 0.5)
    line(group, 176.5, VIEWPORT_TOP, 176.5, HEIGHT)
    element(group, "use", href="#loom-title-mark", x=15, y=8, width=20, height=20)
    title = "Loom" if scene == "profiles-empty" else "Loom (Portable TUN) 已连接 · 演示网络甲"
    text(group, 42, 18, title)
    text(group, WIDTH - 63, 18, "−", 18, anchor="middle")
    text(group, WIDTH - 21, 18, "×", 18, anchor="middle")
    sidebar(group, scene)
    return group


def sidebar(parent, scene):
    rect(parent, 16, 54, 40, 40, "url(#brand-bg)", radius=6)
    element(parent, "use", href="#loom-tile-mark", x=16, y=54, width=40, height=40)
    text(parent, 67, 68, "Loom", 20, weight=600)
    text(parent, 68, 90, "你的连接配置", 10, MUTED)
    text(parent, 16, 123, "连接配置", 12, MUTED, 600)
    plus = element(parent, "g", data_ui="icon-button", aria_label="添加连接配置")
    rect(plus, 132, 104, CONTROL_HEIGHT, CONTROL_HEIGHT, LIGHT["neutral"], radius=CONTROL_RADIUS)
    rect(plus, 142, 119, 12, 2, INK)
    rect(plus, 147, 114, 2, 12, INK)
    line(parent, 16, HEIGHT - 64, 160, HEIGHT - 64)
    text(parent, 16, HEIGHT - 46, "双击名称可重命名", 10, MUTED)
    text(parent, 16, HEIGHT - 24, "同时只运行一个连接", 10, MUTED)
    if scene == "profiles-empty":
        return
    selected = 1 if scene in ("join-empty", "join-error") else 0
    for index in range(2):
        top = 144 + index * (PROFILE_ROW_HEIGHT + PROFILE_ROW_GAP)
        group = element(parent, "g", data_ui="profile-row", data_selected=str(index == selected).lower())
        if index == selected:
            rect(group, 12, top, 152, PROFILE_ROW_HEIGHT, SELECTED, radius=CONTROL_RADIUS)
            rect(group, 12, top + 20, 2, 24, ACCENT, radius=1)
        title = "演示网络甲" if index == 0 else "演示空配置" if selected == 1 else "演示网络乙"
        status = "已连接" if index == 0 else "导入失败" if scene == "join-error" else "未加入" if selected == 1 else "未连接"
        if index == 0:
            path(group, f"M23 {top + 19}l3 3 6-7", INK, 1.5)
        else:
            circle(group, 27.5, top + 18.5, 3.5, ERROR if scene == "join-error" else LIGHT["inactive"])
        title_y = top + 20
        if scene == "profile-rename" and index == 0:
            input_height = 24
            rect(group, 40, title_y - input_height // 2, 116, input_height,
                 SURFACE, ACCENT, radius=4, data_ui="input")
            text(group, 48, title_y, "demo-renamed", 12, weight=600)
            line(group, 138.5, title_y - 8, 138.5, title_y + 8, INK, 1)
        else:
            text(group, 41, title_y, title, 12, weight=600 if index == selected else 400)
        text(group, 41, top + 46, status, 11, MUTED)


def heading(parent, label, delete=False, connected=False):
    text(parent, LEFT, 72, label, 20, weight=600)
    if delete:
        button(parent, RIGHT - 90, 57, 90, "删除配置", "disabled" if connected else "secondary", height=28)


def status_icon(parent, x, y, state):
    color = INK if state == "connected" else ERROR if state == "error" else MUTED
    fill = LIGHT["error_tint"] if state == "error" else LIGHT["neutral"]
    circle(parent, x, y, 16, fill)
    if state == "connected":
        path(parent, f"M{x-8} {y}l6 6 11-12", color, 2)
    elif state == "error":
        path(parent, f"M{x-6} {y-6}l12 12m0-12l-12 12", color, 2)
    else:
        rect(parent, x - 7, y - 1, 14, 2, color)


def connection_summary(parent, fixed=False):
    extra = 24 if fixed else 0
    group = panel(parent, 104, 112 + extra, "connection-summary")
    status_icon(group, 232, 136, "connected")
    text(group, 264, 136, "已连接", 20, weight=500)
    button(group, 740, 120, 96, "断开")
    if fixed:
        text(group, 264, 159, "系统 TUN 已启用；本地 HTTP/SOCKS 代理：192.0.2.10:10080。", 11, MUTED, 500)
    panel_divider(group, 168 + extra)
    text(group, INNER_LEFT, 192 + extra, "Device  demo-device-a", 11, MUTED)
    return 112 + extra


def service_policies(parent, top, *, picker_open=False, href=None):
    text(parent, LEFT, top + 16, "服务策略", 14, weight=500)
    if href:
        parent = element(parent, "a", href=href, aria_label="收起服务策略" if picker_open else "展开服务策略")
    group = element(parent, "g", data_ui="service-policy-select", data_state="open" if picker_open else "closed",
                    aria_label="服务策略共用下拉菜单")
    left = LEFT + 80
    field_top = top + POLICY_FIELD_INSET
    outline = 2 if picker_open else 1
    border = ACCENT if picker_open else OUTLINE
    rect(group, left, field_top, RIGHT - left, POLICY_FIELD_HEIGHT, border, radius=6)
    rect(group, left + outline, field_top + outline, RIGHT - left - 2 * outline,
         POLICY_FIELD_HEIGHT - 2 * outline, SURFACE, radius=6 - outline)
    divider = RIGHT - 36
    rect(group, divider, field_top + 4, 1, POLICY_FIELD_HEIGHT - 8, LINE)
    rect(group, divider + 4, field_top + 4, 28, POLICY_FIELD_HEIGHT - 8,
         SELECTED if picker_open else LIGHT["subtle"], radius=4)
    text(group, left + 10, field_top + POLICY_FIELD_HEIGHT / 2, DEMO_ACTIVE_POLICY, 12, INK, 500)
    cx, cy = RIGHT - 18, field_top + POLICY_FIELD_HEIGHT // 2
    rise = -3 if picker_open else 3
    path(group, f"M{cx-6} {cy-rise}L{cx} {cy+rise}L{cx+6} {cy-rise}", MUTED, 2)


def service_policy_menu(parent, top):
    options = (
        "国内站点 / 停用",
        "国内站点 / 出口 A ✓",
        "国内站点 / 出口 B",
        "境外 API / 停用",
        "境外 API / 最优出口",
        DEMO_ACTIVE_POLICY,
        "全网兜底 / 出口 C",
    )
    left = LEFT + 80
    row_height = 23
    group = element(parent, "g", data_ui="service-policy-menu")
    rect(group, left + 0.5, top + 0.5, RIGHT - left - 1, len(options) * row_height + 1, SURFACE, OUTLINE)
    for index, label in enumerate(options):
        y = top + 1 + index * row_height
        active_row = label == DEMO_ACTIVE_POLICY
        if active_row:
            rect(group, left + 1, y, RIGHT - left - 2, row_height, SELECTED)
        text(group, left + 10, y + row_height / 2, label, 12, LIGHT["accent_ink"] if active_row else INK)


def route_node(parent, x, y, label, kind):
    group = element(parent, "g", data_ui="path-node-icon", transform=f"translate({x} {y}) scale(.8)")
    if kind == "device":
        path(group, "M-7.5 -7.5h15v10h-15zM0 3v4M-4 7H4")
    elif kind == "server":
        for offset in (-5, 5):
            rect(group, -6.5, offset - 3, 13, 6, "none", MUTED, 1)
            path(group, f"M-3 {offset}h0.5m3.5 0h4")
    else:
        circle(group, 0, 0, 7.5, "none", stroke=MUTED, stroke_width=1)
        element(group, "ellipse", cx=0, cy=0, rx=3.5, ry=7.5, fill="none", stroke=MUTED)
        path(group, "M-7 0H7")
    if label:
        text(parent, x, y + 25, label, 11, anchor="middle")


def route_row(parent, top, service, healthy=True, expanded=False):
    group = element(parent, "g", data_ui="route-row", data_service=service)
    text(group, INNER_LEFT, top + 20, service, 12, weight=500)
    evidence = "TCP/TLS 与 UDP/DNS 已验证" if healthy else "默认候选 · 暂无业务观测"
    text(group, RIGHT - 104, top + 20, evidence, 11, MUTED, anchor="end")
    status = "可用" if healthy else "测量未知"
    # Reserve the same space for the check and the unknown-state dot.
    status_width = 36 + len(status) * 11
    status_left = INNER_RIGHT - status_width
    badge = element(group, "g", data_ui="status-badge", data_state="available" if healthy else "unknown")
    rect(badge, status_left, top + 8, status_width, 24, LIGHT["neutral"], radius=12)
    if healthy:
        path(badge, f"M{status_left + 10} {top + 20}l3 3 6-7", INK, 1.5)
    else:
        circle(badge, status_left + 14, top + 20, 2, MUTED)
    text(badge, status_left + 24, top + 20, status, 11, INK if healthy else MUTED)
    for start, end in zip(ROUTE_NODE_CENTERS, ROUTE_NODE_CENTERS[1:]):
        line(group, start + 13, top + 64.5, end - 13, top + 64.5, OUTLINE)
    prefix = "demo-prefix-a" if healthy else "demo-prefix-b"
    labels = ("本机", prefix, "demo-exit", "目标地址")
    for x, label, kind in zip(ROUTE_NODE_CENTERS, labels, ("device", "server", "server", "target")):
        route_node(group, x, top + 64, label, kind)
    if not expanded:
        return ROUTE_HEIGHT
    detail_top = top + ROUTE_HEIGHT
    panel_divider(group, detail_top)
    observations = (
        "业务目标：https://web.example/ · 可用",
        "观测范围：demo-web · 候选 demo-candidate-a · 网络 demo-network",
        "业务采样：2030-01-01 10:00:00 UTC · 有效至：2030-01-01 10:05:00 UTC",
    ) if healthy else ("业务目标：https://web.example/ · 未知（没有对应唯一样本）",)
    for index, observation in enumerate(observations):
        text(group, INNER_LEFT, detail_top + 23 + index * 24, observation, 11, MUTED)
    reason_y = detail_top + 56 + len(observations) * 24
    text(group, INNER_LEFT, reason_y, "选路说明", 12, weight=500)
    text(group, INNER_LEFT, reason_y + 19, "selector 回读为当前候选" if healthy else "等待真实业务结果", 11)
    text(group, INNER_LEFT, reason_y + 41, "selector 回读完成：2030-01-01 10:00:20 UTC", 11, MUTED)
    return reason_y + 64 - top


def multipath_route_row(parent, top, service, expanded):
    group = element(parent, "g", data_ui="route-row", data_service=service)
    text(group, INNER_LEFT, top + 16, service, 12)
    text(group, INNER_RIGHT, top + 16, f"{len(DEMO_PATHS)} 条路径使用中", 12,
         LIGHT["accent_ink"], anchor="end")
    text(group, INNER_LEFT, top + 36, f"固定出口  {DEMO_FIXED_EXIT}", 12, MUTED)

    table = element(group, "g", data_ui="multipath-table")
    first_hop_x = INNER_LEFT + 12
    path_x = 307
    connection_x, retry_x = 625, INNER_RIGHT - 12
    down_x, up_x = (698, 763) if expanded else (748, retry_x)
    heading_y = top + 55
    text(table, first_hop_x, heading_y, "首跳", 11, MUTED)
    text(table, path_x, heading_y, "实际路径", 11, MUTED)
    text(table, down_x, heading_y, "有效下行", 11, MUTED, anchor="end")
    text(table, up_x, heading_y, "有效上行", 11, MUTED, anchor="end")
    if expanded:
        text(table, connection_x, heading_y, "连接数", 11, MUTED, anchor="end")
        text(table, retry_x, heading_y, "补发字节", 11, MUTED, anchor="end")

    row_top = heading_y + 11
    row_height, row_gap = 34, 6
    for transport, relay, down, up, retry in DEMO_PATHS:
        row = element(table, "g", data_ui="observed-path")
        rect(row, INNER_LEFT, row_top, INNER_RIGHT - INNER_LEFT, row_height, LIGHT["subtle"], radius=8)
        y = row_top + row_height // 2
        text(row, first_hop_x, y, transport, 11, MUTED)
        route_node(row, path_x + 7, y, "", "device")
        text(row, path_x + 20, y, "本机", 11)
        path(row, f"M357 {y - 3}l3 3-3 3", OUTLINE, 1.3)
        exit_x = 378
        if relay:
            route_node(row, 378, y, "", "server")
            text(row, 391, y, relay, 11)
            path(row, f"M467 {y - 3}l3 3-3 3", OUTLINE, 1.3)
            exit_x = 491
        route_node(row, exit_x, y, "", "server")
        text(row, exit_x + 13, y, DEMO_FIXED_EXIT, 11)
        text(row, down_x, y, down, 12, LIGHT["accent_ink"], anchor="end")
        text(row, up_x, y, up, 12, LIGHT["accent_ink"], anchor="end")
        if expanded:
            text(row, connection_x, y, "1 条", 11, anchor="end")
            text(row, retry_x, y, retry, 11, anchor="end")
        row_top += row_height + row_gap
    row_bottom = row_top - row_gap
    if not expanded:
        return row_bottom + 12 - top

    text(group, INNER_LEFT, row_bottom + 20, "默认候选  WG 直达", 11, MUTED)
    text(group, 602, row_bottom + 20, "选择回读  10:00:19 UTC", 11, MUTED, anchor="end")
    text(group, INNER_RIGHT, row_bottom + 20, "业务回读  10:00:20 UTC", 11, MUTED, anchor="end")
    panel_divider(group, row_bottom + 35)
    text(group, INNER_LEFT, row_bottom + 52, "HTTPS 探测", 12)
    text(group, 308, row_bottom + 52, "https://api.example/health  ·  可用  ·  96 ms", 11, MUTED)
    text(group, INNER_LEFT, row_bottom + 76, "候选 demo-intl-wg   采样 10:00:18 UTC   有效至 10:01:18 UTC", 11, MUTED)
    return row_bottom + 97 - top


def route_panel(parent, top, services, expanded=False, *, fixed_paths=False, details_link=None):
    group = element(parent, "g", data_ui="panel", data_kind="routes")
    background = rect(group, LEFT, top, CONTENT_WIDTH, 0, SURFACE, radius=PANEL_RADIUS)
    text(group, INNER_LEFT, top + 24, "当前路径" if fixed_paths else "当前选路", 14,
         weight=400 if fixed_paths else 500)
    detail_label = "收起详情" if expanded else "详细信息"
    action = element(group, "a", href=details_link, aria_label=detail_label) if details_link else group
    button(action, 740, top + 8, 96, detail_label)
    panel_divider(group, top + PANEL_HEADER_HEIGHT)
    row_top = top + PANEL_HEADER_HEIGHT
    for index, (service, healthy) in enumerate(services):
        if index:
            panel_divider(group, row_top)
        if fixed_paths and service == "demo-api":
            row_top += multipath_route_row(group, row_top, service, expanded)
        else:
            row_top += route_row(group, row_top, service, healthy, expanded)
    background.set("height", str(row_top - top + PANEL_INSET))


def scroll_view(parent, defs, position="top"):
    clip = element(defs, "clipPath", id="content-clip")
    rect(clip, LEFT, VIEWPORT_TOP, CONTENT_WIDTH, VIEWPORT_HEIGHT)
    return element(parent, "g", clip_path="url(#content-clip)", data_ui="scroll-content",
                   data_scroll_position=position)


def connected(parent, defs, scene):
    fixed = scene == "fixed-tun"
    expanded = scene == "path-expanded"
    picker_open = scene == "service-policy-picker"
    # The entire right pane scrolls, as it does in viewport-bottom. The sidebar
    # and titlebar remain outside this clip in every scene.
    content = scroll_view(parent, defs)
    heading(content, "演示网络甲", delete=True, connected=True)
    summary_height = connection_summary(content, fixed)
    mode_top = 104 + summary_height + 24
    picker_link = {"connected": "service-policy-picker.svg", "service-policy-picker": "connected.svg"}.get(scene)
    service_policies(content, mode_top, picker_open=picker_open, href=picker_link)
    services = [("demo-api", True)] if fixed else [("demo-api", True), ("demo-web", False)]
    routes_top = mode_top + CONTROL_HEIGHT + 24
    details_link = {"connected": "path-expanded.svg", "path-expanded": "connected.svg"}.get(scene)
    route_panel(content, routes_top, services, expanded, fixed_paths=True, details_link=details_link)
    if picker_open:
        service_policy_menu(content, mode_top + POLICY_FIELD_INSET + POLICY_FIELD_HEIGHT)


def viewport_bottom(parent, defs):
    content = scroll_view(parent, defs, position="bottom")
    services = [(f"demo-service-{index}", True) for index in range(1, 8)]
    panel_height = PANEL_HEADER_HEIGHT + len(services) * ROUTE_HEIGHT + PANEL_INSET
    route_panel(content, HEIGHT - CONTENT_BOTTOM_PADDING - panel_height, services)


def profiles_empty(parent):
    heading(parent, "连接配置")
    group = panel(parent, 104, 160, "profiles-empty")
    status_icon(group, 232, 136, "empty")
    text(group, 264, 136, "尚无连接配置", 20, weight=500)
    text(group, 264, 168, "完成加入并保存后，配置才会出现在列表中。", 11, MUTED, 500)
    button(group, 264, 208, 152, "添加连接配置", "primary")


def join_draft(parent):
    heading(parent, "添加连接配置")
    group = panel(parent, 104, 336, "join-draft")
    text(group, 216, 128, "保存后保持断开，现有连接继续运行。", 11, MUTED)
    panel_divider(group, 152)
    text(group, 216, 176, "配置名称", 12, weight=500)
    rect(group, 216, 192, CONTENT_WIDTH - 32, CONTROL_HEIGHT, SURFACE, OUTLINE, CONTROL_RADIUS, data_ui="input")
    text(group, 228, 206, "demo-unsaved-input")
    text(group, 216, 256, "加入邀请", 12, weight=500)
    text(group, 216, 280, "二维码 PNG 或 .loom-invite 文件，也可从剪贴板粘贴。", 11, MUTED)
    button(group, 216, 300, 152, "选择邀请文件")
    button(group, 380, 300, 152, "粘贴二维码")
    text(group, 216, 347, "导入中控提供的加入二维码后，才会保存连接配置。", 11, MUTED)
    panel_divider(group, 376)
    button(group, 604, 392, 96, "取消")
    button(group, 712, 392, 124, "加入并保存", "disabled")


def join_unavailable(parent, error=False):
    heading(parent, "演示空配置", delete=True)
    # State, recovery actions and the still-running connection share one surface.
    group = panel(parent, 104, 256, "join-error" if error else "join-empty")
    status_icon(group, 232, 136, "error" if error else "empty")
    text(group, 264, 136, "导入失败" if error else "此配置尚未加入", 20, weight=500)
    if error:
        text(group, 264, 168, "演示邀请已过期，请使用新的邀请重试。", 11, ERROR, 500)
    else:
        text(group, 264, 168, "导入此配置的加入邀请，加入后保持断开。", 11, MUTED, 500)
        text(group, 264, 182, "支持二维码 PNG 或 .loom-invite 文件。", 11, MUTED, 500)
    button(group, 264, 232, 152, "重新选择…" if error else "选择邀请文件", "primary")
    button(group, 428, 232, 132, "粘贴二维码")
    text(group, 264, 288, "也可拖入邀请文件，或按 Ctrl+V 粘贴。", 11, MUTED)
    panel_divider(group, 312)
    text(group, INNER_LEFT, 336, "当前连接：“演示网络甲”", 11, MUTED)


def render(scene, canonical):
    root = ET.Element(f"{{{NS}}}svg", {
        "width": str(WIDTH), "height": str(HEIGHT),
        "viewBox": f"0 0 {WIDTH} {HEIGHT}", "role": "img",
        "aria-labelledby": "scene-title scene-description",
        "font-family": "'Segoe UI', 'Microsoft YaHei UI', 'Noto Sans CJK SC', sans-serif",
    })
    element(root, "title", id="scene-title").text = f"Loom Windows — {scene}"
    description = (
        "Editable diagram of the Windows client's 876 × 614 DIP client area at 96 DPI. "
        "The visible states use the Win32 review's synthetic scene data."
    )
    if scene == "profiles-empty":
        description += " The empty list offers two entrances to the Add connection profile form."
    elif scene == "join-empty":
        description += (
            " An existing entry requires an invitation. The active connection stays with the other profile."
        )
    elif scene == "join-error":
        description += " The selected entry shows an import error and offers a new invitation file or clipboard input."
    elif scene == "path-expanded":
        description += (
            " The expanded view shows delivered bytes per route and the default choice. "
            "The right pane scrolls to show the remaining Service details."
        )
    elif scene == "service-policy-picker":
        description += " The shared dropdown overlays the current paths and lists individual Service choices."
    if scene in ("connected", "fixed-tun", "path-expanded", "profile-rename"):
        description += " The shared Service policy dropdown displays one entry when closed. Its options are per Service."
        description += " Four observed business routes are listed under the selected Service's fixed exit."
    element(root, "desc", id="scene-description").text = description
    defs = element(root, "defs")
    logo_definitions(defs, canonical)
    window = frame(root, scene)
    if scene == "profiles-empty":
        profiles_empty(window)
    elif scene == "join-draft":
        join_draft(window)
    elif scene in ("join-empty", "join-error"):
        join_unavailable(window, scene == "join-error")
    elif scene == "viewport-bottom":
        viewport_bottom(window, defs)
    else:
        connected(window, defs, scene)
    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="unicode") + "\n"


def main():
    canonical = ET.parse(ROOT / "assets/loom-logo-v4.svg").getroot()
    OUT.mkdir(parents=True, exist_ok=True)
    for scene in SCENES:
        (OUT / f"{scene}.svg").write_text(render(scene, canonical), encoding="utf-8")
    write_dark_examples(OUT, SAMPLES["windows"])
    print(f"Generated {len(SCENES)} light and {len(SAMPLES['windows'])} dark Windows design SVGs.")


if __name__ == "__main__":
    main()
