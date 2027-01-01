// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Screen for offline break-glass codes when this device has no network.
// All challenge generation, rate limiting, verification, and pause timing run in `vigil-ffi`.

import SwiftUI
import UIKit
import VigilAppleShims

struct OfflineCodeView: View {
    @ObservedObject var model: VigilAppModel
    @State private var codeInput = ""
    @State private var copiedChallenge = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    explanationCard

                    if let leftSecs = model.offlineState.activeLeftSecs {
                        activePauseCard(leftSecs: leftSecs)
                    }

                    challengeCard
                    codeEntryCard
                }
                .padding(16)
            }
            .background(VigilTheme.background.ignoresSafeArea())
            .navigationTitle("Offline Code")
            .task {
                await model.loadOfflineState()
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 1_000_000_000)
                    guard !Task.isCancelled else { break }
                    await model.refreshOfflineCountdown()
                }
            }
        }
    }

    private var explanationCard: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Works without internet")
                .font(.headline)
                .foregroundStyle(VigilTheme.ink)
            Text("Call your ally and read the challenge below to them. They give you a code that pauses filtering for a limited time.")
                .font(.subheadline)
                .foregroundStyle(VigilTheme.secondaryInk)
            Text("Vigil keeps reporting during that time, and your ally is told that a code was used. Restarting this device ends the pause.")
                .font(.subheadline)
                .foregroundStyle(VigilTheme.secondaryInk)
        }
        .vigilCard()
    }

    private func activePauseCard(leftSecs: UInt64) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Offline pause active")
                .font(.headline)
                .foregroundStyle(VigilTheme.ok)
            Text("Filtering resumes in \(VigilDurationFormat.hoursAndMinutes(leftSecs)). Heartbeats and events continue.")
                .font(.subheadline)
                .foregroundStyle(VigilTheme.ink)
        }
        .vigilCard(borderColor: VigilTheme.ok)
    }

    private var challengeCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Read this to your ally")
                .font(.headline)
                .foregroundStyle(VigilTheme.ink)

            if let challenge = model.offlineState.challenge {
                Text(challenge)
                    .font(.system(.title3, design: .monospaced).weight(.semibold))
                    .foregroundStyle(VigilTheme.ink)
                    .textSelection(.enabled)
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(VigilTheme.background)
                    .overlay(Rectangle().stroke(VigilTheme.rule, lineWidth: 1))
                    .accessibilityLabel(Self.spelledOut(challenge))

                HStack(spacing: 12) {
                    Button {
                        UIPasteboard.general.string = challenge
                        copiedChallenge = true
                    } label: {
                        Text(copiedChallenge ? "Copied" : "Copy")
                            .font(.subheadline.weight(.semibold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .background(VigilTheme.surface)
                            .foregroundStyle(VigilTheme.accent)
                            .overlay(Rectangle().stroke(VigilTheme.accent, lineWidth: 1))
                    }

                    Button {
                        copiedChallenge = false
                        Task {
                            await model.issueNewOfflineChallenge()
                        }
                    } label: {
                        Text("New challenge")
                            .font(.subheadline.weight(.semibold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .background(VigilTheme.surface)
                            .foregroundStyle(VigilTheme.ink)
                            .overlay(Rectangle().stroke(VigilTheme.rule, lineWidth: 1))
                    }
                    .disabled(model.isRedeemingCode)
                }
            } else {
                Text("Unavailable. Vigil could not make a challenge for this device. Check enrollment or restart this device.")
                    .font(.subheadline)
                    .foregroundStyle(VigilTheme.danger)
            }
        }
        .vigilCard()
    }

    private var codeEntryCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Code from your ally")
                .font(.headline)
                .foregroundStyle(VigilTheme.ink)

            TextField("e.g. 2-K9M2-P7XQ", text: $codeInput)
                .font(.system(.body, design: .monospaced))
                .textInputAutocapitalization(.characters)
                .autocorrectionDisabled()
                .padding(10)
                .background(VigilTheme.background)
                .overlay(Rectangle().stroke(VigilTheme.rule, lineWidth: 1))

            Button {
                Task {
                    let accepted = await model.redeemOfflineCode(codeInput)
                    if accepted {
                        codeInput = ""
                        copiedChallenge = false
                    }
                }
            } label: {
                HStack {
                    Spacer()
                    if model.isRedeemingCode {
                        ProgressView()
                            .tint(VigilTheme.accentText)
                    } else {
                        Text("Use code")
                            .font(.subheadline.weight(.semibold))
                    }
                    Spacer()
                }
                .padding(.vertical, 12)
                .background(VigilTheme.accent)
                .foregroundStyle(VigilTheme.accentText)
            }
            .disabled(model.isRedeemingCode || model.offlineState.challenge == nil)

            if let message = model.offlineStatusMessage {
                Text(message)
                    .font(.footnote)
                    .foregroundStyle(model.offlineIsError ? VigilTheme.danger : VigilTheme.ok)
            }
        }
        .vigilCard()
    }

    /// Separate characters by spaces so VoiceOver reads each letter and digit individually.
    private static func spelledOut(_ challenge: String) -> String {
        challenge
            .filter { $0 != "-" }
            .map(String.init)
            .joined(separator: " ")
    }
}
