// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import FamilyControls
import SwiftUI
import VigilAppleShims

/// Entry point of the Vigil iPhone and iPad app.
/// Never turns on the packet tunnel or content filter automatically until #572 carries allowed traffic.
@main
struct VigilApp: App {
    @StateObject private var model = VigilAppModel()

    var body: some Scene {
        WindowGroup {
            RootView(model: model)
                .onOpenURL { url in
                    model.handleIncomingURL(url)
                }
        }
    }
}

struct RootView: View {
    @ObservedObject var model: VigilAppModel

    var body: some View {
        if model.status.enrolled && !model.status.ended {
            TabView {
                StatusView(model: model)
                    .tabItem {
                        Label("Status", systemImage: "shield")
                    }
                AskView(model: model)
                    .tabItem {
                        Label("Ask", systemImage: "hand.raised")
                    }
                OfflineCodeView(model: model)
                    .tabItem {
                        Label("Offline Code", systemImage: "key")
                    }
            }
            .tint(VigilTheme.accent)
        } else {
            StatusView(model: model)
        }
    }
}

struct StatusView: View {
    @Environment(\.scenePhase) private var scenePhase
    @ObservedObject var model: VigilAppModel
    @ObservedObject private var screenTime = AuthorizationCenter.shared

    var body: some View {
        NavigationStack {
            List {
                if model.status.ended {
                    releasedSection
                } else if model.status.enrolled {
                    enrolledSection
                } else {
                    unenrolledSection
                }

                Section("For developers: what this app can read") {
                    ForEach(model.readings + [.screenTime(screenTime.authorizationStatus)]) { reading in
                        VStack(alignment: .leading) {
                            Text(reading.name)
                            Text(reading.value)
                                .foregroundStyle(VigilTheme.secondaryInk)
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
                .listRowBackground(VigilTheme.surface)
            }
            .scrollContentBackground(.hidden)
            .background(VigilTheme.background)
            .navigationTitle("Vigil")
            .sheet(isPresented: $model.showEnrollmentSheet) {
                EnrollmentView(model: model)
            }
        }
        .task(id: scenePhase) {
            if scenePhase == .active {
                await model.refreshOnActive()
            }
        }
    }

    private var unenrolledSection: some View {
        Section {
            Text("Vigil does not protect this device yet.")
                .font(.headline)
                .foregroundStyle(VigilTheme.ink)
            Text("This app is unfinished. It has no rules and sends no reports. Nobody is told if you delete it.")
            Text("You do not have to do anything here. Ask your ally how this device is covered until the app is finished.")
            Button("Enroll this device") {
                model.errorMessage = nil
                model.showEnrollmentSheet = true
            }
            .foregroundStyle(VigilTheme.accent)
        }
        .listRowBackground(VigilTheme.surface)
    }

    private var enrolledSection: some View {
        Group {
            Section {
                Text("Enrolled with Vigil, but traffic filtering is not switched on yet.")
                    .font(.headline)
                    .foregroundStyle(VigilTheme.ink)
                Text("This device verifies signed rules and sends heartbeats when iOS lets it run. Network traffic filtering waits for packet forwarding.")
                    .foregroundStyle(VigilTheme.secondaryInk)
                if let leftSecs = model.status.offlinePauseLeftSecs {
                    Text("Offline pause active: \(VigilDurationFormat.hoursAndMinutes(leftSecs)) left. Heartbeats and reports continue.")
                        .font(.subheadline)
                        .foregroundStyle(VigilTheme.ok)
                }
            }
            .listRowBackground(VigilTheme.surface)

            Section("Device status") {
                LabeledContent("Your ally", value: allyDescription)
                if let shortID = model.status.deviceShortIDHex {
                    LabeledContent("Device code", value: shortID)
                }
                if let server = model.status.serverURL {
                    LabeledContent("Server", value: server)
                }
                LabeledContent("Verified policy", value: policyDescription)
                LabeledContent("Last contact", value: lastContactDescription)
                LabeledContent("Clock", value: clockDescription)
                if let errorMessage = model.errorMessage {
                    Text(errorMessage)
                        .font(.footnote)
                        .foregroundStyle(VigilTheme.danger)
                }
                Button {
                    Task {
                        await model.syncNow()
                    }
                } label: {
                    HStack {
                        Text(model.isBusy ? "Syncing..." : "Sync now")
                        Spacer()
                        if model.isBusy {
                            ProgressView()
                        }
                    }
                }
                .disabled(model.isBusy)
                .foregroundStyle(VigilTheme.accent)
            }
            .listRowBackground(VigilTheme.surface)
        }
    }

    private var releasedSection: some View {
        Section {
            Text("Vigil has ended on this device.")
                .font(.headline)
                .foregroundStyle(VigilTheme.ink)
            if model.status.endNotCounted {
                Text("A signed release ended protection, but the server did not count the report. Tell your ally.")
            } else if model.status.endReported {
                Text("Your key holders released this device and the server recorded it.")
            } else {
                Text("Your key holders released this device. Waiting to confirm with the server.")
            }
        }
        .listRowBackground(VigilTheme.surface)
    }

    private var allyDescription: String {
        let name = model.status.moderatorName.trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty ? "Not given" : name
    }

    private var policyDescription: String {
        if let version = model.status.policyVersion {
            return "Version \(version)"
        }
        return "None"
    }

    private var lastContactDescription: String {
        guard let unix = model.status.lastContactUnixSecs else {
            return "Unknown"
        }
        let date = Date(timeIntervalSince1970: TimeInterval(unix))
        return date.formatted(date: .abbreviated, time: .shortened)
    }

    private var clockDescription: String {
        if model.status.clockTampered {
            return "Tampered"
        }
        return model.status.clockVerified ? "Verified" : "Unverified"
    }
}
