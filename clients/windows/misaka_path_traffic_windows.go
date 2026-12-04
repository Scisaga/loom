//go:build windows

package main

import (
	"fmt"
	"math"
	"strings"
	"time"
)

type misakaPathNode struct {
	name string
	box  portableRect
}

type misakaTrafficRow struct {
	path        windowsObservedPath
	nodes       []misakaPathNode
	top, height int32
}

type misakaTrafficLayout struct {
	rows                             []misakaTrafficRow
	pathX, pathWidth                 int32
	connectionsX, downX, upX, retryX int32
	footer, height                   int32
	details                          misakaPathDetailLayout
}

func (app *portableGUI) misakaObservedPaths(row windowsPathDisplay, width int32) misakaTrafficLayout {
	s := app.scale
	end := width - s(28)
	layout := misakaTrafficLayout{pathX: s(103), upX: end}
	if app.pathsExpanded {
		layout.retryX = end
		layout.upX -= s(68)
	}
	layout.downX = layout.upX - s(75)
	pathEnd := layout.downX - s(75)
	if app.pathsExpanded {
		layout.connectionsX = pathEnd
		pathEnd -= s(46)
	}
	layout.pathWidth = max(s(74), pathEnd-layout.pathX-s(8))
	rowY := s(64)
	for _, path := range row.Observed.Rows {
		entry := misakaTrafficRow{path: path, top: rowY}
		x, y, lineHeight := int32(0), int32(0), s(20)
		for index, name := range append([]string{"本机"}, strings.Split(path.Chain, " › ")...) {
			space := s(18)
			if index > 0 {
				space += s(11)
			}
			maxLabelWidth := max(s(20), layout.pathWidth-space-s(4))
			metrics, err := app.skin.canvas.measurePathText(name, maxLabelWidth, s(11))
			labelWidth, labelHeight := maxLabelWidth, s(20)
			if err == nil {
				labelWidth = min(maxLabelWidth, int32(math.Ceil(float64(metrics.width)))+s(2))
				labelHeight = max(labelHeight, int32(math.Ceil(float64(metrics.height))))
			}
			if x > 0 && x+space+labelWidth > layout.pathWidth {
				x, y, lineHeight = 0, y+lineHeight, s(20)
			}
			entry.nodes = append(entry.nodes, misakaPathNode{name, misakaRect(x+space, y, labelWidth, labelHeight)})
			x += space + labelWidth + s(3)
			lineHeight = max(lineHeight, labelHeight)
		}
		entry.height = max(s(34), y+lineHeight+s(14))
		layout.rows = append(layout.rows, entry)
		rowY += entry.height + s(6)
	}
	if len(layout.rows) == 0 {
		rowY = s(50)
	}
	layout.footer, layout.height = rowY, rowY+s(12)
	if app.pathsExpanded {
		layout.details = app.misakaPathDetails(row, max(s(40), width-s(32)))
		layout.height = rowY + s(65)
		if blocks := layout.details.businessBlocks; len(blocks) > 0 {
			layout.height += blocks[len(blocks)-1].bodyBounds.bottom + s(12)
		}
	} else if len(layout.rows) == 0 {
		layout.height = rowY + s(36)
	}
	return layout
}

func (app *portableGUI) paintMisakaObservedPaths(row windowsPathDisplay, area portableRect) {
	s, c, colors := app.scale, app.skin.canvas, app.misakaColors()
	width := area.right - area.left
	layout := app.misakaObservedPaths(row, width)
	left := area.left + s(16)
	label := func(text string, x, y, w int32, color uint32, align uint32) {
		c.Text(text, misakaRect(area.left+x, area.top+y, w, s(20)), s(11), 400, color, align)
	}
	label(strings.TrimPrefix(row.Service, "internet:"), s(16), s(4), width-s(190), colors.text, 0)
	statusColor := colors.muted
	if len(layout.rows) > 0 {
		statusColor = colors.accentText
	}
	label(row.Observed.statusLabel(), width-s(180), s(4), s(164), statusColor, 2)
	label("固定出口  "+row.Observed.Exit, s(16), s(25), width-s(32), colors.muted, 0)
	if len(layout.rows) > 0 {
		label("首跳", s(28), s(43), s(70), colors.muted, 0)
		label("实际路径", layout.pathX, s(43), layout.pathWidth, colors.muted, 0)
		label("有效下行", layout.downX-s(72), s(43), s(72), colors.muted, 2)
		label("有效上行", layout.upX-s(72), s(43), s(72), colors.muted, 2)
		if app.pathsExpanded {
			label("连接数", layout.connectionsX-s(56), s(43), s(56), colors.muted, 2)
			label("补发字节", layout.retryX-s(64), s(43), s(64), colors.muted, 2)
		}
	}
	small := func(dip int32) int32 { return max(1, s(dip*3)/4) }
	for _, entry := range layout.rows {
		c.Fill(misakaRect(left, area.top+entry.top, width-s(32), entry.height), colors.sidebar, s(8))
		y := entry.top + (entry.height-s(20))/2
		label(entry.path.FirstHop, s(28), y, s(70), colors.muted, 0)
		for index, node := range entry.nodes {
			x := area.left + layout.pathX + node.box.left
			top := area.top + entry.top + s(7) + node.box.top
			middle := top + s(10)
			if index > 0 {
				paintMisakaLine(c, x-s(25), middle-s(3), x-s(22), middle, s(1), colors.outline)
				paintMisakaLine(c, x-s(22), middle, x-s(25), middle+s(3), s(1), colors.outline)
			}
			paintMisakaPathGlyph(c, x-s(12), middle, index, len(entry.nodes)+1, small, colors.muted, colors.sidebar)
			c.Paragraph(node.name, misakaRect(x, top+s(2), node.box.right-node.box.left, node.box.bottom-node.box.top), s(11), 400, colors.text)
		}
		label(entry.path.Down, layout.downX-s(72), y, s(72), colors.accentText, 2)
		label(entry.path.Up, layout.upX-s(72), y, s(72), colors.accentText, 2)
		if app.pathsExpanded {
			label(fmt.Sprintf("%d 条", entry.path.Connections), layout.connectionsX-s(56), y, s(56), colors.text, 2)
			label(entry.path.Reinjected, layout.retryX-s(64), y, s(64), colors.text, 2)
		}
	}
	if app.pathsExpanded || len(layout.rows) == 0 {
		candidate := "暂无已选路径"
		if row.Candidate != "" {
			candidate = "默认候选  " + row.Chain
		}
		label(candidate, s(16), layout.footer+s(4), width-s(32), colors.muted, 0)
	}
	if app.pathsExpanded {
		label("选择回读  "+windowsDetailTime(row.SelectorReadAt), s(16), layout.footer+s(24), width-s(32), colors.muted, 0)
		if row.Observed.At != 0 {
			label("业务回读  "+time.UnixMilli(row.Observed.At).UTC().Format("15:04:05 UTC"), s(16), layout.footer+s(24), width-s(32), colors.muted, 2)
		}
		c.Fill(misakaRect(left, area.top+layout.footer+s(52), width-s(32), s(1)), colors.divider, 0)
		for _, block := range layout.details.businessBlocks {
			bounds := block.bodyBounds
			y := area.top + layout.footer + s(62)
			c.Paragraph(block.body, misakaRect(left+bounds.left, y+bounds.top, bounds.right-bounds.left, bounds.bottom-bounds.top),
				s(misakaDetailBodySize), 400, colors.muted)
		}
	}
}
