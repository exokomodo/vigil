// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Screen for requesting a pause or website from the ally and seeing locally verified outcomes.
// Asking opens nothing; a request is shown as approved only when this device has verified its
// moderator-signed grant through `vigil-ffi`.

import SwiftUI
import VigilAppleShims

struct AskView: View {
    private enum RequestKind: String, CaseIterable, Identifiable {
        case site = "A website"
        case pause = "A pause"
        var id: String { rawValue }
    }

    private struct DurationOption: Identifiable, Hashable {
        let secs: UInt64
        let label: String
        var id: UInt64 { secs }
    }

    private static let siteDurations: [DurationOption] = [
        DurationOption(secs: 900, label: "15 minutes"),
        DurationOption(secs: 3_600, label: "1 hour"),
        DurationOption(secs: 14_400, label: "4 hours"),
        DurationOption(secs: 86_400, label: "1 day"),
        DurationOption(secs: 604_800, label: "7 days"),
    ]

    private static let pauseDurations: [DurationOption] = [
        DurationOption(secs: 900, label: "15 minutes"),
        DurationOption(secs: 3_600, label: "1 hour"),
        DurationOption(secs: 14_400, label: "4 hours"),
        DurationOption(secs: 86_400, label: "1 day"),
    ]

    @ObservedObject var model: VigilAppModel
    @State private var requestKind: RequestKind = .site
    @State private var siteAddress = ""
    @State private var wholeSite = false
    @State private var selectedDurationSecs: UInt64 = 3_600
    @State private var reason = ""
    @State private var showDropConfirm = false

    private var availableDurations: [DurationOption] {
        requestKind == .pause ? Self.pauseDurations : Self.siteDurations
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    introCard

                    if model.accessRequests.waiting == nil && model.accessRequests.hasArrived {
                        arrivalCard
                    }

                    if let waiting = model.accessRequests.waiting {
                        waitingCard(waiting)
                    } else {
                        requestFormCard
                    }

                    requestsListCard
                }
                .padding(16)
            }
            .background(VigilTheme.background.ignoresSafeArea())
            .navigationTitle("Ask Your Ally")
            .alert("Drop this request?", isPresented: $showDropConfirm) {
                Button("Keep it", role: .cancel) {}
                Button("Drop it", role: .destructive) {
                    Task {
                        await model.discardWaitingAccessRequest()
                    }
                }
            } message: {
                Text("What you wrote is deleted from this device. If it already reached the server, your ally still sees it.")
            }
            .onChange(of: requestKind) { newKind in
                model.askErrorMessage = nil
                if newKind == .pause && !Self.pauseDurations.contains(where: { $0.secs == selectedDurationSecs }) {
                    selectedDurationSecs = 3_600
                }
            }
            .task {
                while !Task.isCancelled {
                    await model.refreshAccessRequests()
                    try? await Task.sleep(nanoseconds: 20_000_000_000)
                }
            }
            .onDisappear {
                model.forgetAccessRequestArrival()
            }
        }
    }

    private var introCard: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Asking opens nothing on its own.")
                .font(.headline)
                .foregroundStyle(VigilTheme.ink)
            Text("Your ally gets a message and decides. If they approve, this device opens what they allow once it verifies their signed grant. Vigil keeps reporting throughout.")
                .font(.subheadline)
                .foregroundStyle(VigilTheme.secondaryInk)
        }
        .vigilCard()
    }

    private var arrivalCard: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Sent to your ally")
                .font(.headline)
                .foregroundStyle(VigilTheme.ok)
            Text("Your request reached your Vigil server. Check below for your ally's answer.")
                .font(.subheadline)
                .foregroundStyle(VigilTheme.ink)
        }
        .vigilCard(borderColor: VigilTheme.ok)
    }

    private func waitingCard(_ waiting: VigilWaitingAccessRequest) -> some View {
        let isSending = waiting.result == nil
        let title: String
        switch waiting.result {
        case nil:
            title = "Sending"
        case "no_answer":
            title = "Not known whether it arrived"
        default:
            title = "Not sent yet"
        }

        let detail: String
        switch waiting.result {
        case nil:
            detail = "Your request is being sent to your Vigil server."
        case "not_reached":
            detail = "Your request was not sent because your Vigil server could not be reached. This device keeps it and tries again."
        case "no_answer":
            detail = "Your Vigil server gave no answer, so it is not known whether your request arrived. This device checks before trying again."
        case "too_many":
            detail = "Your request was not sent because there were too many requests in the last hour. This device keeps it and tries again later."
        case VigilAccessRequests.unreadableResult:
            detail = "A request that was not sent yet can no longer be read. Drop it and write it again."
        default:
            detail = "Your Vigil server did not take your request, so your ally did not receive it. You can try again, or drop it and write a new one."
        }

        return VStack(alignment: .leading, spacing: 12) {
            Text(title)
                .font(.headline)
                .foregroundStyle(VigilTheme.warning)
            Text(detail)
                .font(.subheadline)
                .foregroundStyle(VigilTheme.ink)

            if !isSending {
                HStack(spacing: 12) {
                    if waiting.result != VigilAccessRequests.unreadableResult {
                        Button {
                            Task {
                                await model.retryWaitingAccessRequest()
                            }
                        } label: {
                            Text("Try to send now")
                                .font(.subheadline.weight(.semibold))
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 10)
                                .background(VigilTheme.accent)
                                .foregroundStyle(VigilTheme.accentText)
                        }
                        .disabled(model.isAskBusy)
                    }

                    Button {
                        showDropConfirm = true
                    } label: {
                        Text("Drop this request")
                            .font(.subheadline.weight(.semibold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .background(VigilTheme.surface)
                            .foregroundStyle(VigilTheme.danger)
                            .overlay(Rectangle().stroke(VigilTheme.danger, lineWidth: 1))
                    }
                    .disabled(model.isAskBusy)
                }
            } else {
                ProgressView()
            }
        }
        .vigilCard(borderColor: VigilTheme.warning)
    }

    private var requestFormCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("What do you need?")
                .font(.headline)
                .foregroundStyle(VigilTheme.ink)

            Picker("What do you need?", selection: $requestKind) {
                ForEach(RequestKind.allCases) { kind in
                    Text(kind.rawValue).tag(kind)
                }
            }
            .pickerStyle(.segmented)

            if requestKind == .site {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Website address")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(VigilTheme.ink)
                    TextField("example.com", text: $siteAddress)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .padding(10)
                        .background(VigilTheme.background)
                        .overlay(Rectangle().stroke(VigilTheme.rule, lineWidth: 1))
                    Text("Only the site name is sent, not the page address.")
                        .font(.caption)
                        .foregroundStyle(VigilTheme.secondaryInk)
                    Toggle("Also everything under this name", isOn: $wholeSite)
                        .font(.subheadline)
                        .tint(VigilTheme.accent)
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("For how long?")
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(VigilTheme.ink)
                Picker("For how long?", selection: $selectedDurationSecs) {
                    ForEach(availableDurations) { option in
                        Text(option.label).tag(option.secs)
                    }
                }
                .pickerStyle(.menu)
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(VigilTheme.background)
                .overlay(Rectangle().stroke(VigilTheme.rule, lineWidth: 1))
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("Why do you need it?")
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(VigilTheme.ink)
                TextEditor(text: $reason)
                    .frame(minHeight: 88)
                    .padding(6)
                    .scrollContentBackground(.hidden)
                    .background(VigilTheme.background)
                    .overlay(Rectangle().stroke(VigilTheme.rule, lineWidth: 1))
                Text("Your ally reads this. This device keeps it only until your Vigil server has it.")
                    .font(.caption)
                    .foregroundStyle(VigilTheme.secondaryInk)
            }

            if let errorMessage = model.askErrorMessage {
                Text(errorMessage)
                    .font(.footnote)
                    .foregroundStyle(VigilTheme.danger)
            }

            Button {
                Task {
                    let askedFor: VigilAskedFor = requestKind == .pause
                        ? .pause
                        : .site(address: siteAddress, wholeSite: wholeSite)
                    let ok = await model.submitAccessRequest(
                        askedFor: askedFor,
                        secs: selectedDurationSecs,
                        reason: reason
                    )
                    if ok {
                        siteAddress = ""
                        wholeSite = false
                        reason = ""
                    }
                }
            } label: {
                HStack {
                    Spacer()
                    if model.isAskBusy {
                        ProgressView()
                            .tint(VigilTheme.accentText)
                    } else {
                        Text("Send to your ally")
                            .font(.subheadline.weight(.semibold))
                    }
                    Spacer()
                }
                .padding(.vertical, 12)
                .background(VigilTheme.accent)
                .foregroundStyle(VigilTheme.accentText)
            }
            .disabled(model.isAskBusy)
        }
        .vigilCard()
    }

    private var requestsListCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Your requests for this device")
                    .font(.headline)
                    .foregroundStyle(VigilTheme.ink)
                Spacer()
                Button("Refresh") {
                    Task {
                        await model.refreshAccessRequests()
                    }
                }
                .font(.subheadline.weight(.medium))
                .foregroundStyle(VigilTheme.accent)
            }

            if let stateText = listStatusText {
                Text(stateText)
                    .font(.subheadline)
                    .foregroundStyle(VigilTheme.secondaryInk)
            }

            if let listed = model.accessRequests.listed, !listed.isEmpty {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(listed.enumerated()), id: \.element.id) { index, item in
                        if index > 0 {
                            Rectangle()
                                .fill(VigilTheme.rule)
                                .frame(height: 1)
                                .padding(.vertical, 10)
                        }
                        requestRow(item)
                    }
                }
            }
        }
        .vigilCard()
    }

    private var listStatusText: String? {
        let shown = model.accessRequests
        if shown.isCurrent && shown.listed?.isEmpty == true {
            return "You have not asked for anything yet."
        }
        if shown.isCurrent {
            return nil
        }
        if !model.askWasLoaded {
            return "Asking your Vigil server..."
        }
        if shown.listed == nil || shown.listed?.isEmpty == true {
            return "Unknown. Your Vigil server could not be reached."
        }
        return "Your Vigil server could not be reached just now. Showing the last known list; there may be a newer answer."
    }

    private func requestRow(_ item: VigilShownAccessRequest) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("\(Self.subjectText(item.askedFor)), for \(Self.durationText(item.askedSecs))")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(VigilTheme.ink)
            Text("Asked: \(Self.formatTimestamp(item.askedAt))")
                .font(.caption)
                .foregroundStyle(VigilTheme.secondaryInk)
            Text(Self.stateText(item.state))
                .font(.subheadline)
                .foregroundStyle(Self.stateColor(item.state))
        }
        .accessibilityElement(children: .combine)
    }

    private static func subjectText(_ subject: VigilRequestSubject) -> String {
        switch subject {
        case .pause:
            return "A pause of the filter"
        case .site(let name):
            return name
        case .wholeSite(let name):
            return "\(name) and everything under it"
        case .app(let name):
            return name
        case .other:
            return "Something this app has no words for"
        }
    }

    private static func durationText(_ secs: UInt64) -> String {
        if let match = siteDurations.first(where: { $0.secs == secs }) {
            return match.label
        }
        return VigilDurationFormat.hoursAndMinutes(secs)
    }

    private static func formatTimestamp(_ unixSecs: UInt64) -> String {
        Date(timeIntervalSince1970: TimeInterval(unixSecs))
            .formatted(date: .abbreviated, time: .shortened)
    }

    private static func stateText(_ state: VigilAccessRequestState) -> String {
        switch state {
        case .waiting:
            return "Waiting for your ally's answer."
        case .refused:
            return "Your ally said no."
        case .expired:
            return "Nobody answered in time. You can ask again."
        case .over:
            return "Your ally said yes. The time is over."
        case .approvalMissing:
            return "Your Vigil server says your ally said yes, but this device does not have the signed approval yet. Nothing is open until it does."
        case .unknown:
            return "Unknown. This device cannot tell how it stands. Ask your ally."
        case .approved(let opens, let differs, let beginsAt, let endsAt, let waitsForUse):
            let untilText = formatTimestamp(endsAt)
            let base: String
            if let beginsAt {
                base = "Approved from \(formatTimestamp(beginsAt)) until \(untilText)."
            } else if waitsForUse {
                base = "Approved for one use (up to 1 hour), until \(untilText)."
            } else {
                base = "Approved until \(untilText)."
            }
            if differs {
                return "\(base)\nYour ally approved something else than you asked for: \(subjectText(opens))."
            }
            return base
        }
    }

    private static func stateColor(_ state: VigilAccessRequestState) -> Color {
        switch state {
        case .approved:
            return VigilTheme.ok
        case .refused:
            return VigilTheme.danger
        case .approvalMissing, .unknown:
            return VigilTheme.warning
        case .waiting, .expired, .over:
            return VigilTheme.secondaryInk
        }
    }
}
