// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Draws today's screen time: the ring in the menu bar and in the menu, and the bars in the menu. What to draw comes from
// `Sources/VigilMenuText/ScreenTime.swift`, which has it from the daemon. Each image picks its colors when it is drawn,
// so that it suits a light or a dark menu bar, also after the look of the Mac changed.

#if canImport(AppKit)
import AppKit
import VigilMenuText

/// Whether what is drawn now has a dark background.
private func drawsOnDark() -> Bool {
    NSAppearance.currentDrawing().bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
}

private func nsColor(_ rgb: RGB) -> NSColor {
    NSColor(srgbRed: rgb.red, green: rgb.green, blue: rgb.blue, alpha: 1)
}

/// The grey stripes of unknown time, as the daemon draws them.
private func stripes(_ grey: ShadesDTO) -> NSColor {
    let shade = RGB(hex: drawsOnDark() ? grey.dark : grey.light).map(nsColor) ?? .systemGray
    let tile = NSImage(size: NSSize(width: 3, height: 3), flipped: false) { rect in
        shade.withAlphaComponent(0.6).setFill()
        rect.fill()
        shade.setFill()
        let band = NSBezierPath()
        band.move(to: NSPoint(x: 0, y: 0))
        band.line(to: NSPoint(x: 1.5, y: 0))
        band.line(to: NSPoint(x: 3, y: 1.5))
        band.line(to: NSPoint(x: 3, y: 3))
        band.close()
        band.fill()
        return true
    }
    return NSColor(patternImage: tile)
}

private func fill(_ paint: Paint, grey: ShadesDTO) -> NSColor {
    switch paint {
    case .color(let dark, let light):
        return nsColor(drawsOnDark() ? dark : light)
    case .stripes:
        return stripes(grey)
    }
}

/// The grey of the daemon, or the one of the system if nothing is known about the colors.
private func grey(_ colors: OtherShadesDTO?) -> ShadesDTO {
    colors?.grey ?? ShadesDTO(dark: "#8a8a8a", light: "#6b6b6b")
}

private func colors(of state: ScreenTimeState) -> OtherShadesDTO? {
    if case .known(let data) = state {
        return data.colors
    }
    return nil
}

/// The ring, `side` points wide. Its proportions are those of the daemon's ring in a square of 32.
func ringImage(_ state: ScreenTimeState, side: CGFloat) -> NSImage {
    let drawing = RingDrawing(state)
    let shades = grey(colors(of: state))
    let image = NSImage(size: NSSize(width: side, height: side), flipped: false) { rect in
        let center = NSPoint(x: rect.midX, y: rect.midY)
        let radius = side * 11.5 / 32
        if drawing.outline {
            let circle = NSBezierPath()
            circle.appendArc(withCenter: center, radius: radius, startAngle: 0, endAngle: 360, clockwise: false)
            circle.lineWidth = max(side * 1.5 / 32, 1)
            if drawing.dashed {
                let dashes: [CGFloat] = [side * 3 / 32, side * 2 / 32]
                circle.setLineDash(dashes, count: dashes.count, phase: 0)
            }
            (RGB(hex: drawsOnDark() ? shades.dark : shades.light).map(nsColor) ?? .systemGray).setStroke()
            circle.stroke()
        }
        for arc in drawing.arcs {
            let slice = NSBezierPath()
            slice.appendArc(
                withCenter: center, radius: radius,
                startAngle: CGFloat(arc.start), endAngle: CGFloat(arc.end), clockwise: true
            )
            slice.lineWidth = side * 7 / 32
            fill(arc.paint, grey: shades).setStroke()
            slice.stroke()
        }
        if let mark = drawing.mark {
            let font = NSFont.boldSystemFont(ofSize: side * 17 / 32)
            let text = NSAttributedString(
                string: mark,
                attributes: [.font: font, .foregroundColor: NSColor.labelColor]
            )
            let size = text.size()
            text.draw(at: NSPoint(x: center.x - size.width / 2, y: center.y - size.height / 2))
        }
        return true
    }
    image.isTemplate = false
    return image
}

/// Room for the bars in the menu.
private let barRoom: CGFloat = 80
private let barHeight: CGFloat = 10

private func roundedBar(x: CGFloat, width: CGFloat, color: NSColor) {
    guard width > 0 else { return }
    color.setFill()
    NSBezierPath(roundedRect: NSRect(x: x, y: 0, width: width, height: barHeight), xRadius: 2, yRadius: 2).fill()
}

/// The bar of a category, or of unknown time.
func timeBarImage(share: Double, paint: Paint, colors: OtherShadesDTO) -> NSImage {
    let image = NSImage(size: NSSize(width: barRoom, height: barHeight), flipped: false) { _ in
        let width = CGFloat(barWidth(share, room: Double(barRoom)))
        roundedBar(x: 0, width: width, color: fill(paint, grey: colors.grey))
        return true
    }
    image.isTemplate = false
    return image
}

/// The bar of a daily limit: the whole budget, what is used, and striped what may be used as well.
func limitBarImage(_ limit: LimitBarDTO, colors: OtherShadesDTO) -> NSImage {
    let image = NSImage(size: NSSize(width: barRoom, height: barHeight), flipped: false) { _ in
        let shade = { (shades: ShadesDTO) -> NSColor in
            RGB(hex: drawsOnDark() ? shades.dark : shades.light).map(nsColor) ?? .systemGray
        }
        roundedBar(x: 0, width: barRoom, color: shade(colors.track))
        let widths = limitWidths(limit, room: Double(barRoom))
        if let unsure = widths.unsure {
            roundedBar(x: CGFloat(widths.used), width: CGFloat(unsure), color: stripes(colors.grey))
        }
        roundedBar(x: 0, width: CGFloat(widths.used), color: shade(colors.used))
        return true
    }
    image.isTemplate = false
    return image
}
#endif
