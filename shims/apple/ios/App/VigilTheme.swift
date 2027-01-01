// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Vigil paper/ink palette matching `web/dist/styles.css`.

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

    static let accent = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0xF5 / 255.0, green: 0xC4 / 255.0, blue: 0x00 / 255.0, alpha: 1)
            : UIColor(red: 0x1F / 255.0, green: 0x4F / 255.0, blue: 0xA3 / 255.0, alpha: 1)
    })

    static let danger = Color(red: 0xB4 / 255.0, green: 0x23 / 255.0, blue: 0x18 / 255.0)
}
