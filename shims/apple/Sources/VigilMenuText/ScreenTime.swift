// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Today's screen time for the menu bar app, apart from AppKit so that tests can read it. The numbers, the slices of the
// ring, the bars and their words come from `vigil-daemon usage-today --picture-json` (`picture_data` in
// `crates/vigil-daemon/src/usage_chart.rs`). Nothing here adds them up or judges them: this only turns parts of a whole
// into angles and widths, and says "unknown" when there is no answer that can be read.

import Foundation

/// One color for a dark background and one for a light background, as `#rrggbb`.
public struct ShadesDTO: Codable, Equatable {
    public let dark: String
    public let light: String

    public init(dark: String, light: String) {
        self.dark = dark
        self.light = light
    }
}

public struct OtherShadesDTO: Codable, Equatable {
    public let grey: ShadesDTO
    public let track: ShadesDTO
    public let used: ShadesDTO
}

public struct RingSliceDTO: Codable, Equatable {
    public let name: String
    public let from: Double
    public let share: Double
    /// `nil` for the grey stripes of unknown time.
    public let color: ShadesDTO?

    public init(name: String, from: Double, share: Double, color: ShadesDTO?) {
        self.name = name
        self.from = from
        self.share = share
        self.color = color
    }
}

public struct TimeBarDTO: Codable, Equatable {
    public let name: String
    public let time: String
    public let share: Double
    public let color: ShadesDTO?
}

public struct LimitBarDTO: Codable, Equatable {
    public let id: String
    public let words: [String]
    public let used: Double
    /// `nil` if `used` is exact.
    public let unsure: Double?

    public init(id: String, words: [String], used: Double, unsure: Double?) {
        self.id = id
        self.words = words
        self.used = used
        self.unsure = unsure
    }
}

public struct PictureDataDTO: Codable, Equatable {
    public let known: Bool
    public let ring: [RingSliceDTO]
    public let mark: String?
    public let troubles: [String]
    public let pause: String?
    public let measured: String?
    public let times: [TimeBarDTO]
    public let limits: [LimitBarDTO]
    public let more: [String]
    public let words: String
    public let colors: OtherShadesDTO

    public init(
        known: Bool, ring: [RingSliceDTO], mark: String?, troubles: [String], pause: String?, measured: String?,
        times: [TimeBarDTO], limits: [LimitBarDTO], more: [String], words: String, colors: OtherShadesDTO
    ) {
        self.known = known
        self.ring = ring
        self.mark = mark
        self.troubles = troubles
        self.pause = pause
        self.measured = measured
        self.times = times
        self.limits = limits
        self.more = more
        self.words = words
        self.colors = colors
    }
}

/// What the app knows about today's screen time.
public enum ScreenTimeState: Equatable {
    /// Nothing yet: right after the start, and after sleep.
    case checking
    case known(PictureDataDTO)
    /// No numbers. `reason` is for the user, `detail` for the person who set this up.
    case unknown(reason: String, detail: String?)
}

/// How `usage-today` ended.
public enum ScreenTimeAnswer {
    /// It ended by itself with `exitCode`, and printed `output`. `errors` is what it wrote about a failure.
    case ended(exitCode: Int32, output: Data, errors: String)
    /// It could not be started, or did not end in time.
    case noAnswer(detail: String)
}

public enum ScreenTimeWords {
    public static let heading = "Screen Time Today"
    public static let unknown = "Screen time today: unknown"
    public static let checking = "Screen time today: not known yet"
    public static let noAnswer = "Vigil did not answer. If this stays, tell your ally."
    public static let noNumbers = "Vigil gave no numbers. If this stays, tell your ally."
    public static let limits = "Daily Limits"
    public static let more = "More About Today"
}

/// What an answer of `usage-today --picture-json` is worth. Only an answer that ends well and can be read in full has
/// numbers. A failure is never shown as a day without use.
public func readScreenTime(_ answer: ScreenTimeAnswer) -> ScreenTimeState {
    switch answer {
    case .noAnswer(let detail):
        return .unknown(reason: ScreenTimeWords.noAnswer, detail: detail)
    case .ended(let exitCode, let output, let errors):
        let errors = errors.trimmingCharacters(in: .whitespacesAndNewlines)
        let detail = errors.isEmpty ? "exit code \(exitCode)" : errors
        let data: PictureDataDTO
        do {
            data = try JSONDecoder().decode(PictureDataDTO.self, from: output)
        } catch {
            let why = exitCode == 0 ? "usage-today printed no answer that can be read: \(error)" : detail
            return .unknown(reason: ScreenTimeWords.noNumbers, detail: why)
        }
        guard isReadable(data) else {
            let why = exitCode == 0 ? "usage-today printed parts that are not parts, or colors that are not colors" : detail
            return .unknown(reason: ScreenTimeWords.noNumbers, detail: why)
        }
        guard data.known else {
            let reason = data.words.trimmingCharacters(in: .whitespacesAndNewlines)
            return .unknown(reason: reason.isEmpty ? ScreenTimeWords.noNumbers : reason, detail: detail)
        }
        // Numbers from a command that failed say nothing.
        guard exitCode == 0 else {
            return .unknown(reason: ScreenTimeWords.noNumbers, detail: detail)
        }
        return .known(data)
    }
}

/// Whether every part is a part and every color a color. Anything else is no answer of the daemon.
private func isReadable(_ data: PictureDataDTO) -> Bool {
    let isPart = { (value: Double) in value.isFinite && value >= 0 && value <= 1 }
    let shades = [data.colors.grey, data.colors.track, data.colors.used]
        + data.ring.compactMap(\.color) + data.times.compactMap(\.color)
    let colorsAreColors = shades.allSatisfy { RGB(hex: $0.dark) != nil && RGB(hex: $0.light) != nil }
    let ringIsWhole = data.ring.isEmpty || abs(data.ring.map(\.share).reduce(0, +) - 1) < 0.001
    return colorsAreColors && ringIsWhole
        && data.ring.allSatisfy { isPart($0.from) && isPart($0.share) }
        && data.times.allSatisfy { isPart($0.share) }
        && data.limits.allSatisfy { isPart($0.used) && ($0.unsure.map(isPart) ?? true) }
        && (data.known || data.ring.isEmpty)
}

/// A color, each part from 0 to 1.
public struct RGB: Equatable {
    public let red: Double
    public let green: Double
    public let blue: Double

    public init(red: Double, green: Double, blue: Double) {
        self.red = red
        self.green = green
        self.blue = blue
    }

    /// From `#rrggbb`, or nil for anything else.
    public init?(hex: String) {
        let digits = Array(hex.utf8)
        guard digits.count == 7, digits[0] == UInt8(ascii: "#") else { return nil }
        var parts: [Double] = []
        for start in stride(from: 1, to: 7, by: 2) {
            guard let pair = String(bytes: digits[start..<start + 2], encoding: .ascii),
                  pair.allSatisfy(\.isHexDigit),
                  let value = UInt8(pair, radix: 16)
            else { return nil }
            parts.append(Double(value) / 255)
        }
        self.init(red: parts[0], green: parts[1], blue: parts[2])
    }
}

/// How something is painted.
public enum Paint: Equatable {
    case color(dark: RGB, light: RGB)
    /// The grey stripes of unknown time.
    case stripes

    /// `nil` colors become stripes, as the daemon means them. A color that cannot be read never gets here.
    init(_ shades: ShadesDTO?) {
        if let shades, let dark = RGB(hex: shades.dark), let light = RGB(hex: shades.light) {
            self = .color(dark: dark, light: light)
        } else {
            self = .stripes
        }
    }
}

/// One slice of the ring, in degrees as AppKit counts them: 90 is the top, and it goes clockwise from `start` to `end`.
public struct RingArc: Equatable {
    public let start: Double
    public let end: Double
    public let paint: Paint
}

/// What the ring shows.
public struct RingDrawing: Equatable {
    public let arcs: [RingArc]
    /// A thin grey circle: nothing was measured today, or nothing is known.
    public let outline: Bool
    /// Whether that circle is dashed, because nothing is known.
    public let dashed: Bool
    /// In the middle: `!` if protection is not confirmed, `?` if nothing is known.
    public let mark: String?

    /// Between two slices, in degrees. The same as in the pictures of the daemon.
    public static let gap = 1.2 / 11.5 / (2 * Double.pi) * 360
    /// The shortest slice, in degrees.
    public static let shortest = 0.4 / 11.5 / (2 * Double.pi) * 360

    public init(_ state: ScreenTimeState) {
        guard case .known(let data) = state else {
            arcs = []
            outline = true
            dashed = true
            mark = "?"
            return
        }
        let gap = data.ring.count > 1 ? Self.gap : 0
        arcs = data.ring.map { slice in
            let start = 90 - slice.from * 360
            let sweep = max(slice.share * 360 - gap, Self.shortest)
            return RingArc(start: start, end: start - sweep, paint: Paint(slice.color))
        }
        outline = data.ring.isEmpty
        dashed = false
        mark = data.mark
    }
}

/// The width of a bar that takes `share` of `room`. Even the shortest can be seen.
public func barWidth(_ share: Double, room: Double) -> Double {
    max(min(max(share, 0), 1) * room, 2)
}

/// The two parts of the bar of a limit in `room`: what is used, and after it what may be used as well, which never goes
/// past the end. The second is `nil` if the first is exact.
public func limitWidths(_ limit: LimitBarDTO, room: Double) -> (used: Double, unsure: Double?) {
    let used = limit.used > 0 ? barWidth(limit.used, room: room) : 0
    let unsure = limit.unsure.map { min(barWidth($0, room: room), room - used) }
    return (used, unsure)
}

/// One line of the screen time in the menu.
public struct ScreenTimeLine: Equatable {
    public enum Picture: Equatable {
        case plain
        /// The larger ring.
        case ring
        /// A bar of the time in a category, or of unknown time.
        case time(share: Double, paint: Paint)
        case limit(LimitBarDTO)
    }

    public let title: String
    public let picture: Picture
}

/// What the app shows and says of today's screen time.
public struct ScreenTimeText: Equatable {
    /// What VoiceOver says for the ring, after the state of protection.
    public let spokenRing: String
    /// The lines of the menu, under its heading.
    public let lines: [ScreenTimeLine]
    /// The lines of the submenu with everything else.
    public let moreLines: [String]
    /// What the window adds.
    public let windowText: String

    public init(_ state: ScreenTimeState) {
        switch state {
        case .checking:
            spokenRing = ScreenTimeWords.checking
            lines = [ScreenTimeLine(title: ScreenTimeWords.checking, picture: .ring)]
            moreLines = []
            windowText = "\(ScreenTimeWords.heading)\n\n\(ScreenTimeWords.checking)"
        case .unknown(let reason, let detail):
            spokenRing = ScreenTimeWords.unknown
            lines = [
                ScreenTimeLine(title: ScreenTimeWords.unknown, picture: .ring),
                ScreenTimeLine(title: reason, picture: .plain),
            ]
            moreLines = []
            var parts = [ScreenTimeWords.heading, "\(ScreenTimeWords.unknown). \(reason)"]
            if let detail {
                parts.append("For the person who set this up: \(detail)")
            }
            windowText = parts.joined(separator: "\n\n")
        case .known(let data):
            let measured = data.measured ?? ScreenTimeWords.unknown
            spokenRing = data.mark == "!" ? "\(measured). Protection not confirmed" : measured
            var lines = data.troubles.map { ScreenTimeLine(title: "! \($0)", picture: .plain) }
            if let pause = data.pause {
                lines.append(ScreenTimeLine(title: pause, picture: .plain))
            }
            lines.append(ScreenTimeLine(title: measured, picture: .ring))
            lines += data.times.map {
                ScreenTimeLine(title: "\($0.name): \($0.time)", picture: .time(share: $0.share, paint: Paint($0.color)))
            }
            if !data.limits.isEmpty {
                lines.append(ScreenTimeLine(title: ScreenTimeWords.limits, picture: .plain))
            }
            lines += data.limits.map {
                ScreenTimeLine(title: "\($0.id): \($0.words.joined(separator: " "))", picture: .limit($0))
            }
            self.lines = lines
            moreLines = data.more
            windowText = "\(ScreenTimeWords.heading)\n\n\(data.words)"
        }
    }
}
