// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Vigil paper/ink palette and square-corner surface styling matching `web/dist/styles.css`.

import SwiftUI
import UIKit

enum VigilTheme {
    static let background = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0x11 / 255.0, green: 0x11 / 255.0, blue: 0x11 / 255.0, alpha: 1)
            : UIColor(red: 0xF4 / 255.0, green: 0xF1 / 255.0, blue: 0xE8 / 255.0, alpha: 1)
    })

    static let surface = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0x1E / 255.0, green: 0x1D / 255.0, blue: 0x1B / 255.0, alpha: 1)
            : UIColor(red: 0xFF / 255.0, green: 0xFD / 255.0, blue: 0xF7 / 255.0, alpha: 1)
    })

    static let ink = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0xF4 / 255.0, green: 0xF1 / 255.0, blue: 0xE8 / 255.0, alpha: 1)
            : UIColor(red: 0x11 / 255.0, green: 0x11 / 255.0, blue: 0x11 / 255.0, alpha: 1)
    })

    static let secondaryInk = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0xC9 / 255.0, green: 0xC5 / 255.0, blue: 0xB9 / 255.0, alpha: 1)
            : UIColor(red: 0x55 / 255.0, green: 0x52 / 255.0, blue: 0x4C / 255.0, alpha: 1)
    })

    static let rule = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0x33 / 255.0, green: 0x31 / 255.0, blue: 0x2E / 255.0, alpha: 1)
            : UIColor(red: 0xD8 / 255.0, green: 0xD3 / 255.0, blue: 0xC6 / 255.0, alpha: 1)
    })

    static let accent = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0xF5 / 255.0, green: 0xC4 / 255.0, blue: 0x00 / 255.0, alpha: 1)
            : UIColor(red: 0x1F / 255.0, green: 0x4F / 255.0, blue: 0xA3 / 255.0, alpha: 1)
    })

    static let accentText = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0x11 / 255.0, green: 0x11 / 255.0, blue: 0x11 / 255.0, alpha: 1)
            : UIColor(red: 0xFF / 255.0, green: 0xFD / 255.0, blue: 0xF7 / 255.0, alpha: 1)
    })

    static let ok = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0x4A / 255.0, green: 0xDE / 255.0, blue: 0x80 / 255.0, alpha: 1)
            : UIColor(red: 0x1E / 255.0, green: 0x6B / 255.0, blue: 0x3A / 255.0, alpha: 1)
    })

    static let warning = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0xF5 / 255.0, green: 0xC4 / 255.0, blue: 0x00 / 255.0, alpha: 1)
            : UIColor(red: 0x8A / 255.0, green: 0x5A / 255.0, blue: 0x00 / 255.0, alpha: 1)
    })

    static let danger = Color(red: 0xB4 / 255.0, green: 0x23 / 255.0, blue: 0x18 / 255.0)
}

/// Square-corner paper card with a crisp 1pt ink rule border.
struct VigilCardModifier: ViewModifier {
    var borderColor: Color = VigilTheme.rule

    func body(content: Content) -> some View {
        content
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(16)
            .background(VigilTheme.surface)
            .overlay(
                Rectangle()
                    .stroke(borderColor, lineWidth: 1)
            )
    }
}

extension View {
    func vigilCard(borderColor: Color = VigilTheme.rule) -> some View {
        modifier(VigilCardModifier(borderColor: borderColor))
    }
}

/// Plain-English duration formatter rounded up to whole minutes (matching Android's offline screen).
enum VigilDurationFormat {
    static func hoursAndMinutes(_ secs: UInt64) -> String {
        let totalMinutes = (secs + 59) / 60
        let hours = totalMinutes / 60
        let minutes = totalMinutes % 60
        var parts: [String] = []
        if hours > 0 {
            parts.append(hours == 1 ? "1 hour" : "\(hours) hours")
        }
        if minutes > 0 || parts.isEmpty {
            parts.append(minutes == 1 ? "1 minute" : "\(minutes) minutes")
        }
        return parts.joined(separator: ", ")
    }
}
