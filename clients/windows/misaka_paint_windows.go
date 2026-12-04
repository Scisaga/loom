//go:build windows

package main

import (
	"math"
	"strings"
	"unicode/utf8"
	"unsafe"
)

func (app *portableGUI) paintMisaka(dc uintptr) {
	if dc == 0 || app.skin == nil || app.skin.canvas == nil {
		return
	}
	colors := app.misakaColors()
	var bounds portableRect
	procGetClientRect.Call(app.hwnd, uintptr(unsafe.Pointer(&bounds)))
	c, s := app.skin.canvas, app.scale
	if !app.beginMisakaPaint(dc, bounds) {
		return
	}
	c.Fill(bounds, colors.background, 0)
	c.Fill(misakaRect(0, s(misakaTitleHeight), s(176), bounds.bottom-s(misakaTitleHeight)), colors.sidebar, 0)
	c.Fill(misakaRect(s(176), s(misakaTitleHeight), s(1), bounds.bottom-s(misakaTitleHeight)), colors.divider, 0)
	c.Fill(misakaRect(0, 0, bounds.right, s(misakaTitleHeight)), colors.surface, 0)
	c.Fill(misakaRect(0, s(misakaTitleHeight-1), bounds.right, s(1)), colors.divider, 0)
	c.Text(app.windowTitle(app.snapshot()), misakaRect(s(42), 0, max(1, bounds.right-s(136)), s(misakaTitleHeight)), s(12), 400, colors.text, 0)
	for i, label := range []string{"−", "×"} {
		r := misakaRect(bounds.right-s(int32(2-i)*42), 0, s(42), s(misakaTitleHeight))
		color := colors.text
		if app.skin.hoverCaption == i+1 {
			fill := colors.neutral
			if i == 1 {
				fill = 0xC42B1C
				color = 0xFFFFFF
			}
			c.Fill(r, fill, 0)
		}
		c.Text(label, r, s(18), 400, color, 1)
	}
	c.Text("Loom", misakaRect(s(67), s(misakaTitleHeight+18), s(95), s(28)), s(20), 600, colors.text, 0)
	c.Text("你的连接配置", misakaRect(s(68), s(misakaTitleHeight+45), s(98), s(18)), s(10), 400, colors.muted, 0)
	c.Text("连接配置", misakaRect(s(16), s(misakaTitleHeight+75), s(112), s(24)), s(12), 600, colors.muted, 0)
	c.Fill(misakaRect(s(16), bounds.bottom-s(64), s(144), s(1)), colors.divider, 0)
	c.Text("双击名称可重命名", misakaRect(s(16), bounds.bottom-s(56), s(148), s(20)), s(10), 400, colors.muted, 0)
	c.Text("同时只运行一个连接", misakaRect(s(16), bounds.bottom-s(34), s(148), s(20)), s(10), 400, colors.muted, 0)
	app.finishMisakaPaint(dc)
	app.drawMisakaBrand(dc, true)
}

func (app *portableGUI) paintMisakaPane(dc uintptr) {
	colors := app.misakaColors()
	if dc == 0 || app.skin == nil || app.skin.canvas == nil {
		return
	}
	var bounds portableRect
	procGetClientRect.Call(app.skin.pane, uintptr(unsafe.Pointer(&bounds)))
	if !app.beginMisakaPaint(dc, bounds) {
		return
	}
	c, s := app.skin.canvas, app.scale
	c.Fill(bounds, colors.background, 0)
	c.offsetX, c.offsetY = -s(176), -s(misakaContentOriginY)-app.skin.scrollY
	snapshot := app.snapshot()
	if snapshot.profileDraft != nil {
		app.paintMisakaDraft(c, snapshot)
	} else {
		app.paintMisakaContent(c, snapshot)
	}
	app.finishMisakaPaint(dc)
}

func (app *portableGUI) paintMisakaContent(c *misakaCanvas, snapshot portableGUISnapshot) {
	colors := app.misakaColors()
	s := app.scale
	main, end := s(200), app.misakaContentEnd()
	name := snapshot.profileName
	if name == "" {
		name = "连接配置"
	}
	c.Text(name, misakaRect(main, s(57), end-main-s(110), s(31)), s(20), 600, colors.text, 0)
	if !snapshot.joined {
		app.paintMisakaJoinPanel(c, snapshot)
		return
	}
	hint := app.misakaConnectionHintHeight(snapshot)
	card := misakaRect(main, s(104), end-main, s(112)+hint)
	c.Fill(card, colors.surface, s(12))
	c.Fill(misakaRect(main, s(168)+hint, end-main, s(1)), colors.divider, 0)
	device := "Device  " + snapshot.deviceID
	if snapshot.deviceID == "" {
		device = "尚未保存加入身份"
	}
	c.Text(device, misakaRect(main+s(16), s(168)+hint, end-main-s(32), s(48)), s(11), 400, colors.muted, 0)
	if snapshot.joined {
		c.Text("服务策略", misakaRect(main, s(240)+hint, s(72), s(32)), s(14), 500, colors.text, 0)
		top := s(296) + hint
		c.Fill(misakaRect(main, top, end-main, s(48)+app.misakaPathsHeight()+s(16)), colors.surface, s(12))
		c.Text("当前路径", misakaRect(main+s(16), top, s(140), s(48)), s(14), 400, colors.text, 0)
		c.Fill(misakaRect(main, top+s(48)-s(1), end-main, s(1)), colors.divider, 0)
	}
}

func (app *portableGUI) drawMisakaBrand(dc uintptr, large bool) {
	instance, _, _ := procGetModuleHandle.Call(0)
	s := app.scale
	iconSize := s(misakaTitleIconSize)
	icon, _, _ := procLoadImage.Call(instance, portableIconApp, portableImageIcon, uintptr(iconSize), uintptr(iconSize), portableLRShared)
	if icon == 0 {
		icon = loadPortableAppIcon(instance, portableSMCXSmallIcon, portableSMCYSmallIcon, app.dpi())
	}
	procDrawIconEx.Call(dc, uintptr(s(15)), uintptr((s(misakaTitleHeight)-iconSize)/2), icon, uintptr(iconSize), uintptr(iconSize), 0, 0, portableDrawIconNormal)
	if large {
		// §7.2：窗口内品牌区沿用完整版标志，标题栏继续使用 favicon 原图。
		brand, _, _ := procLoadImage.Call(instance, portableIconBrand, portableImageIcon, uintptr(s(40)), uintptr(s(40)), portableLRShared)
		procDrawIconEx.Call(dc, uintptr(s(16)), uintptr(s(misakaTitleHeight+18)), brand, uintptr(s(40)), uintptr(s(40)), 0, 0, portableDrawIconNormal)
	}
}

func (app *portableGUI) paintMisakaDraft(c *misakaCanvas, snapshot portableGUISnapshot) {
	colors := app.misakaColors()
	s := app.scale
	x, y, w := app.misakaDraftBounds()
	c.Text("添加连接配置", misakaRect(x, s(57), w, s(31)), s(20), 600, colors.text, 0)
	// §7.2：沿用首页的一层内容卡片，名称和邀请控件直接排列，不再嵌套上传面板。
	card := misakaRect(x, y, w, s(336))
	c.Fill(card, colors.surface, s(12))
	c.Text("保存后保持断开，现有连接继续运行。", misakaRect(x+s(16), y, w-s(32), s(48)), s(11), 400, colors.muted, 0)
	c.Fill(misakaRect(x, y+s(48), w, s(1)), colors.divider, 0)
	c.Text("配置名称", misakaRect(x+s(16), y+s(60), w-s(32), s(24)), s(12), 500, colors.text, 0)
	field := misakaRect(x+s(16), y+s(88), w-s(32), s(32))
	c.Fill(field, colors.outline, s(8))
	field.left++
	field.top++
	field.right--
	field.bottom--
	c.Fill(field, colors.surface, s(7))
	c.Text("加入邀请", misakaRect(x+s(16), y+s(140), w-s(32), s(24)), s(12), 500, colors.text, 0)
	c.Text("二维码 PNG 或 .loom-invite 文件，也可从剪贴板粘贴。", misakaRect(x+s(16), y+s(164), w-s(32), s(24)), s(11), 400, colors.muted, 0)
	text := app.skin.inviteLabel
	if text == "" {
		text = "尚未选择加入邀请。"
	}
	color := colors.muted
	if d := snapshot.profileDraft; d != nil {
		if d.Recoverable {
			text = "已有受保护的加入进度，继续时沿用原身份。"
		}
		if d.Detail != "" {
			text = d.Detail
		}
		if d.State == guiError {
			color = colors.error
		}
	}
	if app.skin.draftError != "" {
		text = app.skin.draftError
		color = colors.error
	}
	c.Paragraph(text, misakaRect(x+s(16), y+s(236), w-s(32), s(28)), s(11), 400, color)
	c.Fill(misakaRect(x, y+s(272), w, s(1)), colors.divider, 0)
}

func (app *portableGUI) drawMisakaItem(item *portableDrawItem) bool {
	if item == nil || app.skin == nil || app.skin.canvas == nil {
		return false
	}
	colors := app.misakaColors()
	if item.hwndItem == app.controls.networkList {
		app.drawMisakaProfile(item)
		return true
	}
	if item.hwndItem == app.controls.pathsValue {
		app.drawMisakaPath(item)
		return true
	}
	if item.hwndItem == app.controls.routeCombo {
		app.drawMisakaRoute(item)
		return true
	}
	if item.hwndItem == app.controls.stateIcon {
		app.drawMisakaStatus(item)
		return true
	}
	if item.hwndItem == app.controls.stateValue || item.hwndItem == app.controls.message {
		if !app.beginMisakaPaint(item.dc, item.rect) {
			return true
		}
		fg, size := colors.text, app.scale(20)
		if item.hwndItem == app.controls.message {
			fg, size = colors.muted, app.scale(11)
			if app.snapshot().state == guiError {
				fg = colors.error
			}
		}
		app.skin.canvas.Fill(item.rect, colors.surface, 0)
		if item.hwndItem == app.controls.message {
			app.skin.canvas.Paragraph(misakaControlText(item.hwndItem), item.rect, size, 500, fg)
		} else {
			app.skin.canvas.Text(misakaControlText(item.hwndItem), item.rect, size, 500, fg, 0)
		}
		app.finishMisakaPaint(item.dc)
		return true
	}
	if item.controlType != 4 {
		return false
	} // ODT_BUTTON
	c, s := app.skin.canvas, app.scale
	if !app.beginMisakaPaint(item.dc, item.rect) {
		return true
	}
	r := item.rect
	bg, fg := colors.surface, colors.text
	parent := colors.surface
	if item.hwndItem == app.controls.deleteButton {
		parent = colors.background
	}
	if item.hwndItem == app.controls.addProfileButton {
		parent = colors.sidebar
		bg = colors.neutral
	}
	snapshot := app.snapshot()
	c.Fill(r, parent, 0)
	primary := item.hwndItem == app.controls.draftSubmit || item.hwndItem == app.controls.primaryButton &&
		snapshot.state != guiConnected && !portableStatusAnimated(snapshot.state)
	if primary {
		bg = colors.accent
		fg = colors.onAccent
	}
	if item.itemState&portableODSSelected != 0 {
		if primary {
			bg = colors.pressedAccent
		} else {
			bg = colors.neutral
		}
	}
	disabled := item.itemState&(portableODSDisabled|portableODSGrayed) != 0
	if disabled {
		bg = colors.neutral
		fg = colors.inactive
	}
	border := colors.outline
	if primary || item.hwndItem == app.controls.addProfileButton {
		border = bg
	}
	if disabled {
		border = colors.divider
	} else if item.itemState&portableODSFocus != 0 {
		border = colors.accent
	}
	radius := s(8)
	c.Fill(r, border, radius)
	if border != bg {
		r.left += s(1)
		r.top += s(1)
		r.right -= s(1)
		r.bottom -= s(1)
	}
	c.Fill(r, bg, max(int32(0), radius-s(1)))
	label := misakaControlText(item.hwndItem)
	switch item.hwndItem {
	case app.controls.addProfileButton:
		paintMisakaAdd(c, r, s, fg)
	default:
		c.Text(label, r, s(12), 500, fg, 1)
	}
	app.finishMisakaPaint(item.dc)
	return true
}

func (app *portableGUI) drawMisakaStatus(item *portableDrawItem) {
	colors := app.misakaColors()
	if !app.beginMisakaPaint(item.dc, item.rect) {
		return
	}
	c, s := app.skin.canvas, app.scale
	c.Fill(item.rect, colors.surface, 0)
	state := app.snapshot().state
	ink, fill := colors.muted, colors.neutral
	if state == guiConnected {
		ink = colors.text
	} else if portableStatusAnimated(state) {
		ink = colors.pending
	}
	if state == guiStopping {
		ink, fill = colors.pending, colors.pendingTint
	}
	if state == guiError {
		ink, fill = colors.error, colors.errorTint
	}
	x, y := (item.rect.left+item.rect.right)/2, (item.rect.top+item.rect.bottom)/2
	paintMisakaEllipse(c, misakaCenteredRect(x, y, s(32), s(32)), fill)
	switch {
	case portableStatusAnimated(state):
		for index := 0; index < portableStatusFrameCount; index++ {
			angle := float64(index)*2*math.Pi/portableStatusFrameCount - math.Pi/2
			phase := (index - app.statusFrame%portableStatusFrameCount + portableStatusFrameCount) % portableStatusFrameCount
			opacity := uint32(64 + (portableStatusFrameCount-1-phase)*191/(portableStatusFrameCount-1))
			color := uint32(0)
			for _, shift := range []uint{0, 8, 16} {
				color |= (((ink>>shift&255)*opacity + (fill>>shift&255)*(255-opacity)) / 255) << shift
			}
			dx, dy := int32(math.Round(math.Cos(angle)*float64(s(10)))), int32(math.Round(math.Sin(angle)*float64(s(10))))
			paintMisakaEllipse(c, misakaCenteredRect(x+dx, y+dy, s(3), s(3)), color)
		}
	case state == guiConnected:
		paintMisakaLine(c, x-s(8), y, x-s(2), y+s(6), s(2), ink)
		paintMisakaLine(c, x-s(2), y+s(6), x+s(9), y-s(6), s(2), ink)
	case state == guiError:
		paintMisakaLine(c, x-s(6), y-s(6), x+s(6), y+s(6), s(2), ink)
		paintMisakaLine(c, x-s(6), y+s(6), x+s(6), y-s(6), s(2), ink)
	default:
		c.Fill(misakaCenteredRect(x, y, s(14), s(2)), ink, 0)
	}
	app.finishMisakaPaint(item.dc)
}

func paintMisakaLine(c *misakaCanvas, x1, y1, x2, y2, width int32, color uint32) {
	dx, dy := float64(x2-x1), float64(y2-y1)
	length := math.Hypot(dx, dy)
	if length == 0 {
		return
	}
	cosine, sine := float32(dx/length), float32(dy/length)
	transform := [6]float32{cosine, sine, -sine, cosine, float32(x1 - c.bounds.left), float32(y1 - c.bounds.top)}
	identity := [6]float32{1, 0, 0, 1, 0, 0}
	misakaCOMCall(c.target, 30, uintptr(unsafe.Pointer(&transform)))
	defer misakaCOMCall(c.target, 30, uintptr(unsafe.Pointer(&identity)))
	c.Fill(misakaRect(c.bounds.left, c.bounds.top-width/2, int32(math.Round(length)), width), color, width/2)
}

func (app *portableGUI) drawMisakaProfile(item *portableDrawItem) {
	colors := app.misakaColors()
	c, s := app.skin.canvas, app.scale
	if !app.beginMisakaPaint(item.dc, item.rect) {
		return
	}
	c.Fill(item.rect, colors.sidebar, 0)
	if item.itemID == ^uint32(0) {
		app.finishMisakaPaint(item.dc)
		return
	}
	snapshot := app.snapshot()
	if int(item.itemID) >= len(snapshot.profiles) {
		app.finishMisakaPaint(item.dc)
		return
	}
	profile := snapshot.profiles[item.itemID]
	r := item.rect
	r.bottom -= s(8)
	if item.itemState&portableODSSelected != 0 {
		c.Fill(r, colors.selected, s(8))
		c.Fill(misakaRect(r.left, r.top+s(20), s(2), s(24)), colors.accent, s(1))
	}
	color := colors.inactive
	label := "未连接"
	if profile.State == guiConnected {
		label = "已连接"
	}
	if portableStatusAnimated(profile.State) {
		color = colors.pending
		label = "正在连接"
	}
	if profile.State == guiJoining {
		label = "正在加入"
	}
	if profile.State == guiLoading {
		label = "正在检查"
	}
	if profile.State == guiNeedsJoin {
		label = "未加入"
	}
	if profile.State == guiStopping {
		label = "正在断开"
	}
	if profile.State == guiError {
		color = colors.error
		label = "连接错误"
		if profile.DeviceID == "" {
			label = "导入失败"
		}
	}
	if profile.State == guiConnected {
		paintMisakaCheck(c, r.left+s(15), r.top+s(19), s, colors.text)
	} else if !portableStatusAnimated(profile.State) {
		c.Fill(misakaRect(r.left+s(12), r.top+s(15), s(7), s(7)), color, s(4))
	}
	rename := app.skin.rename && app.skin.renameID == profile.ID
	if rename {
		field := app.misakaRenameField(r)
		c.Fill(field, colors.accent, s(4))
		inset := s(1)
		field.left += inset
		field.top += inset
		field.right -= inset
		field.bottom -= inset
		c.Fill(field, colors.surface, s(4)-inset)
	}
	c.Text(label, misakaRect(r.left+s(29), r.top+s(38), r.right-r.left-s(35), s(16)), s(11), 400, colors.muted, 0)
	app.finishMisakaPaint(item.dc)
	if !rename {
		app.drawMisakaProfileName(item.dc, r, profile.Name, item.itemState&portableODSSelected != 0)
	}
	if portableStatusAnimated(profile.State) {
		icon := app.statusIcons.icon(profile.State, app.statusFrame, app.statusIcon)
		procDrawIconEx.Call(item.dc, uintptr(r.left+s(8)), uintptr(r.top+s(10)), icon, uintptr(s(16)), uintptr(s(16)), 0, 0, portableDrawIconNormal)
	}
}

// §7.2：操作符号使用几何中心，避免系统字体的基线与字符留白改变可见位置。
func paintMisakaAdd(c *misakaCanvas, bounds portableRect, scale func(int32) int32, color uint32) {
	x, y := (bounds.left+bounds.right)/2, (bounds.top+bounds.bottom)/2
	c.Fill(misakaCenteredRect(x, y, scale(12), scale(2)), color, 0)
	c.Fill(misakaCenteredRect(x, y, scale(2), scale(12)), color, 0)
}

func misakaCenteredRect(x, y, width, height int32) portableRect {
	return misakaRect(x-width/2, y-height/2, width, height)
}

func paintMisakaCheck(c *misakaCanvas, x, y int32, scale func(int32) int32, color uint32) {
	paintMisakaLine(c, x-scale(4), y, x-scale(1), y+scale(3), scale(1), color)
	paintMisakaLine(c, x-scale(1), y+scale(3), x+scale(5), y-scale(4), scale(1), color)
}

func paintMisakaPathNode(c *misakaCanvas, x, y int32, index, count int, scale func(int32) int32, colors *misakaPalette) {
	cx, cy := float32(x), float32(y)
	outer, inner := float32(scale(34))/2, float32(scale(32))/2
	c.Ellipse(cx, cy, outer, outer, colors.divider)
	c.Ellipse(cx, cy, inner, inner, colors.sidebar)
	paintMisakaPathGlyph(c, x, y, index, count, scale, colors.muted, colors.sidebar)
}

func paintMisakaPathGlyph(c *misakaCanvas, x, y int32, index, count int, scale func(int32) int32, ink, fill uint32) {
	cx, cy := float32(x), float32(y)
	stroke := max(int32(1), scale(1))
	if index == count-1 {
		// §1：目标地址使用地址球面符号，不把它绘成服务器。
		radius, meridian := float32(scale(16))/2, float32(scale(8))/2
		c.Ellipse(cx, cy, radius, radius, ink)
		c.Ellipse(cx, cy, radius-float32(stroke), radius-float32(stroke), fill)
		c.Ellipse(cx, cy, meridian, radius, ink)
		c.Ellipse(cx, cy, meridian-float32(stroke), radius-float32(stroke), fill)
		c.Fill(misakaCenteredRect(x, y, scale(14), stroke), ink, 0)
		return
	}
	if index == 0 {
		monitor := misakaCenteredRect(x, y-scale(2), scale(16), scale(11))
		c.Fill(monitor, ink, stroke)
		monitor.left += stroke
		monitor.top += stroke
		monitor.right -= stroke
		monitor.bottom -= stroke
		c.Fill(monitor, fill, 0)
		c.Fill(misakaCenteredRect(x, y+scale(5), stroke, scale(5)), ink, 0)
		c.Fill(misakaCenteredRect(x, y+scale(7), scale(9), stroke), ink, 0)
		return
	}
	for _, offset := range []int32{-5, 5} {
		server := misakaCenteredRect(x, y+scale(offset), scale(14), scale(7))
		c.Fill(server, ink, stroke)
		server.left += stroke
		server.top += stroke
		server.right -= stroke
		server.bottom -= stroke
		c.Fill(server, fill, 0)
		c.Fill(misakaCenteredRect(x-scale(3), y+scale(offset), stroke, stroke), ink, 0)
		c.Fill(misakaCenteredRect(x+scale(2), y+scale(offset), scale(4), stroke), ink, 0)
	}
}

func paintMisakaEllipse(c *misakaCanvas, rect portableRect, color uint32) {
	c.Ellipse(float32(rect.left+rect.right)/2, float32(rect.top+rect.bottom)/2, float32(rect.right-rect.left)/2, float32(rect.bottom-rect.top)/2, color)
}

func (app *portableGUI) drawMisakaRoute(item *portableDrawItem) {
	colors := app.misakaColors()
	c, s := app.skin.canvas, app.scale
	if !app.beginMisakaPaint(item.dc, item.rect) {
		return
	}
	defer app.finishMisakaPaint(item.dc)
	label := "选择服务策略…"
	if int(item.itemID) < len(app.routeVisible) {
		snapshot := app.snapshot()
		index := app.routeVisible[item.itemID]
		if index < len(snapshot.routeOptions) {
			label = snapshot.routeOptions[index].Label
		}
	}
	if item.itemState&portableODSComboBoxEdit != 0 {
		if app.routeFiltering {
			label = app.routeFilter
		}
		app.drawMisakaRouteField(item, label)
		return
	}
	bg, fg := colors.surface, colors.text
	if item.itemState&portableODSSelected != 0 {
		bg, fg = colors.selected, colors.accentText
	}
	if item.itemState&portableODSDisabled != 0 {
		bg, fg = colors.neutral, colors.muted
	}
	c.Fill(item.rect, bg, 0)
	r := item.rect
	r.left += s(9)
	r.right -= s(18)
	c.Text(label, r, s(12), 400, fg, 0)
}

func (app *portableGUI) drawMisakaRouteField(item *portableDrawItem, label string) {
	colors := app.misakaColors()
	c, s := app.skin.canvas, app.scale
	r := item.rect
	dropped, _, _ := procSendMessage.Call(item.hwndItem, portableCBGetDroppedState, 0, 0)
	outline := s(1)
	border, fill := colors.outline, colors.surface
	ink, arrowFill := colors.text, colors.sidebar
	if item.itemState&portableODSDisabled != 0 || app.skin.route.pending != nil {
		border, fill, ink, arrowFill = colors.divider, colors.neutral, colors.muted, colors.neutral
	} else if dropped != 0 || item.itemState&portableODSFocus != 0 {
		outline, border, arrowFill = s(2), colors.accent, colors.selected
	}
	// Clear the complete child surface before drawing the rounded outline.
	c.Fill(r, colors.background, 0)
	c.Fill(r, border, s(6))
	c.Fill(portableRect{r.left + outline, r.top + outline, r.right - outline, r.bottom - outline}, fill, s(6)-outline)

	divider := r.right - s(36)
	c.Fill(misakaRect(divider, r.top+s(4), s(1), r.bottom-r.top-s(8)), colors.divider, 0)
	c.Fill(misakaRect(divider+s(4), r.top+s(4), s(28), r.bottom-r.top-s(8)), arrowFill, s(4))
	c.Text(label, portableRect{r.left + s(10), r.top, divider - s(8), r.bottom}, s(12), 500, ink, 0)
	cx, cy := r.right-s(18), (r.top+r.bottom)/2
	rise := s(3)
	if dropped != 0 {
		rise = -rise
	}
	paintMisakaLine(c, cx-s(6), cy-rise, cx, cy+rise, s(2), colors.muted)
	paintMisakaLine(c, cx, cy+rise, cx+s(6), cy-rise, s(2), colors.muted)
}

func (app *portableGUI) drawMisakaPath(item *portableDrawItem) {
	colors := app.misakaColors()
	c, s := app.skin.canvas, app.scale
	if !app.beginMisakaPaint(item.dc, item.rect) {
		return
	}
	c.Fill(item.rect, colors.surface, 0)
	if int(item.itemID) >= len(app.skin.lastPaths) {
		r := item.rect
		r.bottom -= s(12)
		c.Fill(r, colors.surface, s(8))
		text := "未连接；连接成功后显示各服务的实际路径。"
		if app.snapshot().state == guiConnected {
			text = "当前选路未知，正在读取本机实际状态。"
		}
		c.Text(text, misakaRect(r.left+s(18), r.top+s(24), r.right-r.left-s(36), s(50)), s(12), 400, colors.muted, 0)
		app.finishMisakaPaint(item.dc)
		return
	}
	row := app.skin.lastPaths[item.itemID]
	r := item.rect
	last := int(item.itemID) == len(app.skin.lastPaths)-1
	// §7.3.3：所有服务共用一个面板，只有首尾保留圆角，行间以细线分隔。
	c.Fill(r, colors.surface, 0)
	if !last {
		c.Fill(misakaRect(r.left, r.bottom-s(1), r.right-r.left, s(1)), colors.divider, 0)
	}
	if row.Observed != nil {
		app.paintMisakaObservedPaths(row, r)
		app.finishMisakaPaint(item.dc)
		return
	}
	color := colors.muted
	if row.Health == "部分失败" {
		color = colors.pending
	}
	if row.Health == "探测失败" || row.Health == "不可用" {
		color = colors.error
	}
	serviceWidth := min(s(200), (r.right-r.left-s(110))/3)
	serviceLabel := row.Service
	c.Text(serviceLabel, misakaRect(r.left+s(16), r.top+s(8), serviceWidth, s(24)), s(12), 500, colors.text, 0)
	if row.LinkLabels == "" {
		quality := row.MeasurementSummary
		if quality == "" || quality == "未知" {
			quality = "近期测量未知"
		}
		qualityLeft := r.left + s(30) + serviceWidth
		c.Text(quality, misakaRect(qualityLeft, r.top+s(8), r.right-s(104)-qualityLeft, s(24)), s(11), 400, colors.muted, 2)
		healthLabel := row.Health
		if healthLabel == "" || healthLabel == "未知" {
			healthLabel = "测量未知"
		}
		healthWidth := s(36 + int32(utf8.RuneCountInString(healthLabel))*11)
		health := misakaRect(r.right-s(16)-healthWidth, r.top+s(8), healthWidth, s(24))
		healthFill := colors.neutral
		if row.Health == "可用" {
			color = colors.text
		}
		if color == colors.error {
			healthFill = colors.errorTint
		} else if color == colors.pending {
			healthFill = colors.pendingTint
		}
		c.Fill(health, healthFill, s(12))
		if row.Health == "可用" {
			paintMisakaCheck(c, health.left+s(14), health.top+s(12), s, color)
		} else {
			paintMisakaEllipse(c, misakaRect(health.left+s(12), health.top+s(10), s(4), s(4)), color)
		}
		c.Text(healthLabel, misakaRect(health.left+s(24), health.top, healthWidth-s(36), s(24)), s(11), 400, color, 0)
	}
	// §7.3.3：只拆分只读显示字符串用于布局，不由名称推导路径或操作 selector。
	nodes := strings.Split(row.Chain, " → ")
	if len(nodes) < 2 || row.Candidate == "" {
		c.Text("实际路径未知", misakaRect(r.left+s(14), r.top+s(40), r.right-r.left-s(28), s(30)), s(12), 400, colors.muted, 0)
		if !app.pathsExpanded {
			app.finishMisakaPaint(item.dc)
			return
		}
	}
	links := strings.Split(row.LinkLabels, "\n")
	// §7.3.3：换行时重复衔接节点，跨行的那一段也必须有连线与测量。
	for start := 0; start < len(nodes)-1; start += 3 {
		count := min(4, len(nodes)-start)
		usable := r.right - r.left - s(112)
		step := usable / int32(max(1, count-1))
		y := r.top + s(misakaPathBaseHeight(row)-48+int32(start/3)*88)
		if start > 0 {
			c.Text("↳", misakaRect(r.left+s(12), y-s(12), s(22), s(24)), s(16), 400, colors.muted, 1)
		}
		for index := 0; index < count; index++ {
			x := r.left + s(56) + int32(index)*step
			if count == 1 {
				x = r.left + s(56)
			}
			if index < count-1 {
				c.Fill(misakaRect(x+s(24), y, step-s(48), s(1)), colors.outline, 0)
				if start+index < len(links) {
					parts := strings.Split(links[start+index], " · ")
					lines := []string{links[start+index]}
					if len(parts) > 2 {
						lines = []string{strings.Join(parts[:2], " · "), strings.Join(parts[2:], " · ")}
					}
					for line, text := range lines {
						top := y - s(22+int32(len(lines)-1-line)*14)
						c.Text(text, misakaRect(x+s(10), top, step-s(20), s(16)), s(10), 400, colors.muted, 1)
					}
				}
			}
			paintMisakaPathNode(c, x, y, start+index, len(nodes), s, colors)
			// §7.2：两端标签按可用对称宽度收窄，不将文字挤离节点的中心轴。
			labelWidth := min(s(120), step-s(6), (x-r.left-s(10))*2, (r.right-s(10)-x)*2)
			left := x - labelWidth/2
			label := nodes[start+index]
			if start+index == len(nodes)-1 {
				label = strings.Replace(label, "目标", "目标地址", 1)
			}
			c.Text(label, misakaRect(left, y+s(23), labelWidth, s(20)), s(11), 400, colors.text, 1)
		}
	}
	if app.pathsExpanded {
		base := misakaPathBaseHeight(row) + (misakaPathNodeRows(row)-1)*88
		c.Fill(misakaRect(r.left, r.top+s(base), r.right-r.left, s(1)), colors.divider, 0)
		y := r.top + s(base+16)
		width := r.right - r.left - s(32)
		details := app.misakaPathDetails(row, width)
		place := func(bounds portableRect) portableRect {
			bounds.left, bounds.right = bounds.left+r.left+s(16), bounds.right+r.left+s(16)
			bounds.top, bounds.bottom = bounds.top+y, bounds.bottom+y
			return bounds
		}
		if details.business != "" {
			for _, block := range details.businessBlocks {
				c.Paragraph(block.body, place(block.bodyBounds), s(misakaDetailBodySize), 400, colors.muted)
			}
		}
		if len(details.blocks) == 0 && details.business == "" {
			c.Paragraph(details.best, place(details.bestBounds), s(misakaDetailBodySize), 400, colors.muted)
		}
		for _, block := range details.blocks {
			c.Paragraph(block.title, place(block.titleBounds), s(misakaDetailTitleSize), misakaDetailTitleWeight, colors.text)
			if block.body != "" {
				c.Paragraph(block.body, place(block.bodyBounds), s(misakaDetailBodySize), 400, colors.muted)
			}
		}
		c.Paragraph("选路说明", place(details.reasonTitleBounds), s(misakaDetailTitleSize), misakaDetailTitleWeight, colors.text)
		c.Paragraph(details.reason, place(details.reasonBounds), s(misakaDetailBodySize), 400, colors.text)
		c.Paragraph(details.read, place(details.readBounds), s(misakaDetailBodySize), 400, colors.muted)
		if details.scope != "" {
			c.Paragraph(details.scope, place(details.scopeBounds), s(misakaDetailBodySize), 400, colors.muted)
		}
	}
	app.finishMisakaPaint(item.dc)
}
