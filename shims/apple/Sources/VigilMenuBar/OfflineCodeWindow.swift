// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The window for offline break-glass codes. It shows the challenge that `vigil-daemon offline-code --json` gives, and hands a
// typed code to `vigil-daemon offline-code --code -` on standard input, never in the arguments. The daemon checks the code
// and decides the pause; the words are in `Sources/VigilMenuText/OfflineCode.swift`.

import Foundation
#if canImport(AppKit)
import AppKit
#endif
import VigilMenuCommand
import VigilMenuText

/// Seconds that `offline-code` has. The daemon itself waits 5 seconds for its own answer.
let offlineCodeLimit: TimeInterval = 15

/// Asks the daemon one question. `code` goes to the command on standard input. It blocks, so never call it on the main
/// thread.
func askOfflineCode(_ question: OfflineCodeQuestion, code: Data?, options: LaunchOptions) -> OfflineCodeState {
    guard let exeURL = resolveDaemonExecutable(explicit: options.daemonBin) else {
        let detail = options.daemonBin ?? "PATH / /usr/local/bin/vigil-daemon"
        return readOfflineCode(.noAnswer(detail: "Could not locate vigil-daemon (\(detail))"), asked: question)
    }
    do {
        let answer = try runCommand(exeURL, question.arguments, input: code, limit: offlineCodeLimit)
        let errors = String(decoding: answer.errors, as: UTF8.self)
        return readOfflineCode(
            .ended(exitCode: answer.exitCode, output: answer.output, errors: errors), asked: question
        )
    } catch {
        return readOfflineCode(.noAnswer(detail: error.localizedDescription), asked: question)
    }
}

#if canImport(AppKit)
/// The parts of the window.
private final class OfflineCodeViews {
    let headline: NSTextField
    let challenge: NSTextField
    let device: NSTextField
    let pause: NSTextField
    let detail: NSTextField
    let copy: NSButton
    let newChallenge: NSButton
    let code: NSTextField
    let apply: NSButton
    let resultHeadline: NSTextField
    let resultBody: NSTextField
    let resultDetail: NSTextField
    let stack: NSStackView

    init(target: AnyObject, copy copyAction: Selector, new newAction: Selector, apply applyAction: Selector) {
        let width: CGFloat = 440
        func wrapping(_ size: CGFloat = NSFont.systemFontSize, bold: Bool = false) -> NSTextField {
            let label = NSTextField(wrappingLabelWithString: "")
            label.preferredMaxLayoutWidth = width
            label.font = bold ? NSFont.boldSystemFont(ofSize: size) : NSFont.systemFont(ofSize: size)
            label.isSelectable = true
            return label
        }

        let explanation = wrapping()
        explanation.stringValue = OfflineCodeWords.explanation
        headline = wrapping(bold: true)
        challenge = NSTextField(labelWithString: "")
        challenge.font = .monospacedSystemFont(ofSize: 22, weight: .semibold)
        challenge.isSelectable = true
        challenge.setAccessibilityLabel("Offline challenge")
        device = NSTextField(labelWithString: "")
        device.font = .monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
        device.isSelectable = true
        pause = wrapping()
        detail = wrapping(NSFont.smallSystemFontSize)
        detail.textColor = .secondaryLabelColor

        copy = NSButton(title: OfflineCodeWords.copyChallenge, target: target, action: copyAction)
        newChallenge = NSButton(title: OfflineCodeWords.newChallenge, target: target, action: newAction)
        let challengeButtons = NSStackView(views: [copy, newChallenge])
        challengeButtons.orientation = .horizontal

        code = NSTextField()
        code.placeholderString = OfflineCodeWords.codePlaceholder
        code.font = .monospacedSystemFont(ofSize: NSFont.systemFontSize + 2, weight: .regular)
        code.setAccessibilityLabel(OfflineCodeWords.codePlaceholder)
        code.cell?.sendsActionOnEndEditing = false
        code.target = target
        code.action = applyAction
        code.widthAnchor.constraint(equalToConstant: 260).isActive = true
        apply = NSButton(title: OfflineCodeWords.applyCode, target: target, action: applyAction)
        let codeRow = NSStackView(views: [code, apply])
        codeRow.orientation = .horizontal

        resultHeadline = wrapping(bold: true)
        resultBody = wrapping()
        resultDetail = wrapping(NSFont.smallSystemFontSize)
        resultDetail.textColor = .secondaryLabelColor

        stack = NSStackView(views: [
            explanation, headline, challenge, device, pause, challengeButtons, detail, codeRow,
            resultHeadline, resultBody, resultDetail,
        ])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 10
        stack.edgeInsets = NSEdgeInsets(top: 20, left: 20, bottom: 20, right: 20)
        stack.setCustomSpacing(18, after: explanation)
        stack.setCustomSpacing(18, after: detail)
        stack.translatesAutoresizingMaskIntoConstraints = false
        stack.widthAnchor.constraint(equalToConstant: width + 40).isActive = true
    }
}

/// What the window says below the code, if anything.
private struct ResultWords {
    let headline: String
    let body: String
    let detail: String
}

final class OfflineCodeWindow: NSObject, NSWindowDelegate {
    private let options: LaunchOptions
    /// Called after every code that was handed to the daemon, whatever it answered, so that the menu shows the state anew.
    private let onCodeApplied: () -> Void
    private var window: NSPanel?
    private var views: OfflineCodeViews?
    /// Only the main thread touches them.
    private var challengeState = OfflineCodeState.checking
    private var result: ResultWords?
    private var isAsking = false
    /// Counts the times that the window was closed, so that an answer to a window that is gone is not shown in a new one.
    private var opening = 0

    init(options: LaunchOptions, onCodeApplied: @escaping () -> Void) {
        self.options = options
        self.onCodeApplied = onCodeApplied
        super.init()
    }

    func show() {
        let window = self.window ?? makeWindow()
        self.window = window
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
        // What the window showed before says nothing about now.
        if !isAsking {
            challengeState = .checking
            result = nil
            render()
            ask(.challenge, code: nil)
        }
    }

    private func makeWindow() -> NSPanel {
        // A panel, because Escape closes one.
        let window = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 480, height: 420),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        window.title = OfflineCodeWords.windowTitle
        window.isReleasedWhenClosed = false
        window.hidesOnDeactivate = false
        window.delegate = self
        let views = OfflineCodeViews(
            target: self, copy: #selector(copyChallenge), new: #selector(newChallenge), apply: #selector(applyCode)
        )
        self.views = views
        let content = NSView()
        content.addSubview(views.stack)
        NSLayoutConstraint.activate([
            views.stack.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            views.stack.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            views.stack.topAnchor.constraint(equalTo: content.topAnchor),
            views.stack.bottomAnchor.constraint(equalTo: content.bottomAnchor),
        ])
        window.contentView = content
        window.initialFirstResponder = views.code
        render()
        window.center()
        return window
    }

    func windowWillClose(_ notification: Notification) {
        // A code is never kept.
        views?.code.stringValue = ""
        result = nil
        challengeState = .checking
        opening += 1
    }

    @objc private func copyChallenge() {
        guard let copyText = OfflineChallengeText(challengeState).copyText else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(copyText, forType: .string)
    }

    @objc private func newChallenge() {
        guard !isAsking else { return }
        result = nil
        challengeState = .checking
        ask(.newChallenge, code: nil)
    }

    @objc private func applyCode() {
        guard !isAsking, let views else { return }
        guard case .answered(.challenge(let challenge)) = challengeState else { return }
        let typed = views.code.stringValue
        views.code.stringValue = ""
        guard let input = offlineCodeInput(typed) else {
            result = ResultWords(headline: OfflineCodeWords.noCode, body: "", detail: "")
            render()
            return
        }
        result = ResultWords(headline: OfflineCodeWords.checking, body: "", detail: "")
        ask(.redeem(forChallenge: challenge.challenge), code: input)
    }

    /// One question at a time. The one that runs ends in time.
    private func ask(_ question: OfflineCodeQuestion, code: Data?) {
        guard !isAsking else { return }
        isAsking = true
        render()
        let opts = options
        let asked = opening
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let state = askOfflineCode(question, code: code, options: opts)
            DispatchQueue.main.async {
                guard let self else { return }
                self.isAsking = false
                let isRedeem: Bool
                if case .redeem = question {
                    isRedeem = true
                    // The daemon may have paused filtering even if the window is gone.
                    self.onCodeApplied()
                } else {
                    isRedeem = false
                }
                guard asked == self.opening else {
                    // The window was closed meanwhile. If it is open again, it waits for a challenge.
                    if self.window?.isVisible == true {
                        self.challengeState = .checking
                        self.ask(.challenge, code: nil)
                    } else {
                        self.render()
                    }
                    return
                }
                if isRedeem {
                    let text = OfflineResultText(state)
                    self.result = ResultWords(headline: text.headline, body: text.body, detail: text.detail)
                    // The challenge and the pause may have changed, whatever the answer.
                    self.challengeState = .checking
                    self.ask(.challenge, code: nil)
                } else {
                    self.challengeState = state
                    self.render()
                }
            }
        }
    }

    private func render() {
        guard let views else { return }
        let text = OfflineChallengeText(challengeState)
        views.headline.stringValue = text.headline
        fill(views.challenge, text.challenge)
        fill(views.device, text.deviceLine)
        fill(views.pause, text.pauseLine)
        fill(views.detail, text.detail)
        views.copy.isEnabled = text.copyText != nil
        views.newChallenge.isEnabled = !isAsking
        views.code.isEnabled = text.challenge != nil
        views.apply.isEnabled = text.challenge != nil && !isAsking
        fill(views.resultHeadline, result?.headline)
        fill(views.resultBody, result?.body)
        fill(views.resultDetail, result?.detail)
    }

    /// Hides a line without words, so that the stack closes up around it.
    private func fill(_ label: NSTextField, _ words: String?) {
        let words = words ?? ""
        label.stringValue = words
        label.isHidden = words.isEmpty
    }
}
#endif
