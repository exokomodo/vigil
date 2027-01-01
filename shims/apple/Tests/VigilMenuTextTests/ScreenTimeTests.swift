// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import XCTest
import VigilMenuText

final class ScreenTimeTests: XCTestCase {
    /// As `vigil-daemon usage-today --picture-json` prints it, for two hours and a half with a limit.
    private let known = """
    {"known":true,
     "ring":[
      {"name":"social","from":0.0,"share":0.3333333333333333,"color":{"dark":"#e76624","light":"#c04a0c"}},
      {"name":"games","from":0.3333333333333333,"share":0.5,"color":{"dark":"#d28e05","light":"#946200"}},
      {"name":"unknown","from":0.8333333333333333,"share":0.16666666666666666,"color":null}],
     "mark":null,"troubles":[],"pause":null,
     "measured":"Measured today: 2 h 30 min",
     "times":[
      {"name":"games","time":"1 h 30 min","share":1.0,"color":{"dark":"#d28e05","light":"#946200"}},
      {"name":"social","time":"30 min","share":0.3333333333333333,"color":{"dark":"#e76624","light":"#c04a0c"}},
      {"name":"unknown","time":"30 min","share":0.3333333333333333,"color":null}],
     "limits":[{"id":"games","words":["1 h 30 min of 2 h 00 min used, 30 min left"],"used":0.75,"unsure":null}],
     "more":["Not in use: 10 min","No record, as when the computer is off: 1 h 00 min"],
     "words":"Measured today: 2 h 30 min\\n  games: 1 h 30 min",
     "colors":{"grey":{"dark":"#8a8a8a","light":"#6b6b6b"},"track":{"dark":"#3a3a3a","light":"#dcdcdc"},
               "used":{"dark":"#9c9c9c","light":"#5f5f5f"}}}
    """

    private let unanswered = """
    {"known":false,"ring":[],"mark":"?","troubles":[],"pause":null,"measured":null,"times":[],"limits":[],"more":[],
     "words":"Vigil does not run, or no account was chosen to see these numbers. If this stays, tell your ally.",
     "colors":{"grey":{"dark":"#8a8a8a","light":"#6b6b6b"},"track":{"dark":"#3a3a3a","light":"#dcdcdc"},
               "used":{"dark":"#9c9c9c","light":"#5f5f5f"}}}
    """

    private func read(_ json: String, exitCode: Int32 = 0, errors: String = "") -> ScreenTimeState {
        readScreenTime(.ended(exitCode: exitCode, output: Data(json.utf8), errors: errors))
    }

    private func knownData() throws -> PictureDataDTO {
        guard case .known(let data) = read(known) else {
            XCTFail("no numbers")
            throw CocoaError(.coderReadCorrupt)
        }
        return data
    }

    private func isUnknown(_ state: ScreenTimeState) -> Bool {
        if case .unknown = state {
            return true
        }
        return false
    }

    func testAnAnswerWithNumbersIsReadInFull() throws {
        let data = try knownData()
        XCTAssertEqual(data.ring.map(\.name), ["social", "games", "unknown"])
        XCTAssertNil(data.ring[2].color)
        XCTAssertEqual(data.times.first?.time, "1 h 30 min")
        XCTAssertEqual(data.limits.first?.used, 0.75)
        XCTAssertNil(data.mark)
    }

    func testNoAnswerIsUnknownAndNeverNothing() {
        let timedOut = readScreenTime(.noAnswer(detail: "vigil-daemon did not answer within 10 seconds"))
        XCTAssertEqual(
            timedOut,
            .unknown(reason: ScreenTimeWords.noAnswer, detail: "vigil-daemon did not answer within 10 seconds")
        )
        let text = ScreenTimeText(timedOut)
        XCTAssertEqual(text.spokenRing, "Screen time today: unknown")
        XCTAssertFalse(text.windowText.contains("0 min"))
        XCTAssertTrue(text.windowText.contains("within 10 seconds"))
        XCTAssertEqual(text.lines.map(\.title), [ScreenTimeWords.unknown, ScreenTimeWords.noAnswer])
        XCTAssertEqual(text.moreLines, [])
    }

    func testTheDaemonSaysWhyThereAreNoNumbers() {
        let state = read(unanswered, exitCode: 1, errors: "no answer from the daemon at /var/run/vigil-usage.sock\n")
        guard case .unknown(let reason, let detail) = state else {
            return XCTFail("numbers without an answer")
        }
        XCTAssertTrue(reason.hasPrefix("Vigil does not run"))
        XCTAssertEqual(detail, "no answer from the daemon at /var/run/vigil-usage.sock")
        XCTAssertEqual(RingDrawing(state).mark, "?")
        XCTAssertTrue(RingDrawing(state).dashed)
    }

    func testAnswersThatCannotBeReadAreUnknown() {
        let broken = [
            "",
            "{}",
            "not json",
            // Cut off.
            String(known.prefix(200)),
            // A part of the ring that is not a part.
            known.replacingOccurrences(of: "\"share\":0.5", with: "\"share\":1.5"),
            // Slices that do not make a whole ring.
            known.replacingOccurrences(of: "\"share\":0.16666666666666666", with: "\"share\":0.5"),
            known.replacingOccurrences(of: "\"used\":0.75", with: "\"used\":-0.75"),
            known.replacingOccurrences(of: "\"#e76624\"", with: "\"orange\""),
            // No numbers, and yet slices.
            known.replacingOccurrences(of: "\"known\":true", with: "\"known\":false"),
        ]
        for json in broken {
            guard case .unknown(let reason, let detail) = read(json) else {
                XCTFail("numbers from \(json)")
                continue
            }
            XCTAssertEqual(reason, ScreenTimeWords.noNumbers, json)
            XCTAssertTrue(detail?.hasPrefix("usage-today printed") ?? false, json)
        }
        let failed = read("", exitCode: 1, errors: "no answer from the daemon\n")
        XCTAssertEqual(failed, .unknown(reason: ScreenTimeWords.noNumbers, detail: "no answer from the daemon"))
        XCTAssertEqual(read("", exitCode: 2), .unknown(reason: ScreenTimeWords.noNumbers, detail: "exit code 2"))
    }

    func testNumbersFromACommandThatFailedAreUnknown() {
        let state = read(known, exitCode: 1)
        XCTAssertTrue(isUnknown(state))
        XCTAssertEqual(RingDrawing(state).arcs, [])
    }

    func testTheRingHasTheSlicesOfTheDaemonClockwiseFromTheTop() throws {
        let drawing = RingDrawing(.known(try knownData()))
        XCTAssertFalse(drawing.outline)
        XCTAssertNil(drawing.mark)
        XCTAssertEqual(drawing.arcs.count, 3)
        let gap = RingDrawing.gap
        let expected: [(Double, Double)] = [(90, 90 - 120 + gap), (-30, -30 - 180 + gap), (-210, -210 - 60 + gap)]
        for (arc, (start, end)) in zip(drawing.arcs, expected) {
            XCTAssertEqual(arc.start, start, accuracy: 0.0001)
            XCTAssertEqual(arc.end, end, accuracy: 0.0001)
            XCTAssertLessThan(arc.end, arc.start)
        }
        XCTAssertEqual(
            drawing.arcs[1].paint,
            .color(dark: RGB(hex: "#d28e05")!, light: RGB(hex: "#946200")!)
        )
        XCTAssertEqual(drawing.arcs[2].paint, .stripes)
        // The same gap as in the pictures of the daemon, about six degrees.
        XCTAssertEqual(gap, 5.98, accuracy: 0.01)
    }

    func testOneSliceIsAWholeRingAndATinyOneCanBeSeen() throws {
        let data = try knownData()
        let one = PictureDataDTO(
            known: true,
            ring: [RingSliceDTO(name: "games", from: 0, share: 1, color: data.ring[1].color)],
            mark: "!", troubles: ["Protection unknown."], pause: nil, measured: data.measured, times: [], limits: [],
            more: [], words: "", colors: data.colors
        )
        let whole = RingDrawing(.known(one))
        XCTAssertEqual(whole.arcs.first?.start, 90)
        XCTAssertEqual(whole.arcs.first?.end, -270)
        XCTAssertEqual(whole.mark, "!")

        let tiny = PictureDataDTO(
            known: true,
            ring: [
                RingSliceDTO(name: "games", from: 0, share: 0.9999, color: data.ring[1].color),
                RingSliceDTO(name: "unknown", from: 0.9999, share: 0.0001, color: nil),
            ],
            mark: nil, troubles: [], pause: nil, measured: data.measured, times: [], limits: [], more: [], words: "",
            colors: data.colors
        )
        let arcs = RingDrawing(.known(tiny)).arcs
        XCTAssertEqual(arcs[1].start - arcs[1].end, RingDrawing.shortest, accuracy: 0.0001)
    }

    func testNothingMeasuredIsAnOutlineAndNothingKnownADashedOne() throws {
        let data = try knownData()
        let nothing = PictureDataDTO(
            known: true, ring: [], mark: nil, troubles: [], pause: nil, measured: "Measured today: 0 min", times: [],
            limits: [], more: [], words: "Measured today: 0 min", colors: data.colors
        )
        let measuredNothing = RingDrawing(.known(nothing))
        XCTAssertTrue(measuredNothing.outline)
        XCTAssertFalse(measuredNothing.dashed)
        XCTAssertNil(measuredNothing.mark)
        for state in [ScreenTimeState.checking, .unknown(reason: "r", detail: nil)] {
            let drawing = RingDrawing(state)
            XCTAssertTrue(drawing.outline && drawing.dashed)
            XCTAssertEqual(drawing.mark, "?")
            XCTAssertEqual(drawing.arcs, [])
        }
    }

    func testTheMenuHasTheLinesOfTheChart() throws {
        let text = ScreenTimeText(.known(try knownData()))
        XCTAssertEqual(text.spokenRing, "Measured today: 2 h 30 min")
        XCTAssertEqual(
            text.lines.map(\.title),
            [
                "Measured today: 2 h 30 min",
                "games: 1 h 30 min",
                "social: 30 min",
                "unknown: 30 min",
                ScreenTimeWords.limits,
                "games: 1 h 30 min of 2 h 00 min used, 30 min left",
            ]
        )
        XCTAssertEqual(text.lines[0].picture, .ring)
        XCTAssertEqual(text.lines[3].picture, .time(share: 1.0 / 3.0, paint: .stripes))
        XCTAssertEqual(text.moreLines.count, 2)
        XCTAssertTrue(text.windowText.hasPrefix("Screen Time Today\n\nMeasured today: 2 h 30 min"))
    }

    func testWhatIsWrongComesFirstAndIsSaid() throws {
        let data = try knownData()
        let wrong = PictureDataDTO(
            known: true, ring: data.ring, mark: "!", troubles: ["Not protected. Tell your ally."],
            pause: "The filter is paused until 14:35.", measured: data.measured, times: data.times,
            limits: data.limits, more: data.more, words: data.words, colors: data.colors
        )
        let text = ScreenTimeText(.known(wrong))
        XCTAssertEqual(text.lines[0].title, "! Not protected. Tell your ally.")
        XCTAssertEqual(text.lines[1].title, "The filter is paused until 14:35.")
        XCTAssertEqual(text.spokenRing, "Measured today: 2 h 30 min. Protection not confirmed")
        XCTAssertEqual(RingDrawing(.known(wrong)).mark, "!")
    }

    func testCheckingIsNotKnownYet() {
        let text = ScreenTimeText(.checking)
        XCTAssertEqual(text.spokenRing, ScreenTimeWords.checking)
        XCTAssertFalse(text.windowText.contains("min"))
    }

    func testBarsAreNeverWiderThanTheirRoomAndCanAlwaysBeSeen() {
        XCTAssertEqual(barWidth(1, room: 80), 80)
        XCTAssertEqual(barWidth(0.5, room: 80), 40)
        XCTAssertEqual(barWidth(0, room: 80), 2)
        XCTAssertEqual(barWidth(3, room: 80), 80)
        XCTAssertEqual(barWidth(-1, room: 80), 2)
    }

    func testABoundOfALimitIsStripedAndStaysInTheBar() {
        let exact = LimitBarDTO(id: "games", words: [], used: 0.75, unsure: nil)
        XCTAssertEqual(limitWidths(exact, room: 80).used, 60)
        XCTAssertNil(limitWidths(exact, room: 80).unsure)

        let bound = LimitBarDTO(id: "games", words: [], used: 0.5, unsure: 0.25)
        XCTAssertEqual(limitWidths(bound, room: 80).used, 40)
        XCTAssertEqual(limitWidths(bound, room: 80).unsure, 20)

        let nothingKnown = LimitBarDTO(id: "games", words: [], used: 0, unsure: 1)
        XCTAssertEqual(limitWidths(nothingKnown, room: 80).used, 0)
        XCTAssertEqual(limitWidths(nothingKnown, room: 80).unsure, 80)

        let usedUp = LimitBarDTO(id: "games", words: [], used: 1, unsure: 0)
        XCTAssertEqual(limitWidths(usedUp, room: 80).unsure, 0)
    }

    func testColorsAreReadOnlyAsTheDaemonWritesThem() {
        XCTAssertEqual(RGB(hex: "#ff0000"), RGB(red: 1, green: 0, blue: 0))
        XCTAssertEqual(RGB(hex: "#338ced")?.blue ?? 0, 237.0 / 255, accuracy: 0.0001)
        for bad in ["", "#fff", "ff0000", "#ff00000", "#gg0000", "#ff 000", "#ff0000\n", "#ÿÿ00"] {
            XCTAssertNil(RGB(hex: bad), bad)
        }
    }
}
