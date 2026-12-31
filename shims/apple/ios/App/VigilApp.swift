// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import FamilyControls
import SwiftUI

/// The app protects nothing yet and says so. It must not turn on the tunnel or the filter: both drop all traffic
/// without a verified policy, which this app cannot get.
@main
struct VigilApp: App {
    var body: some Scene {
        WindowGroup {
            StatusView()
        }
    }
}

struct StatusView: View {
    @Environment(\.scenePhase) private var scenePhase
    @ObservedObject private var screenTime = AuthorizationCenter.shared
    @State private var readings: [Reading] = []

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Text("Vigil does not protect this device yet.")
                        .font(.headline)
                    Text("This app is unfinished. It has no rules and sends no reports. Nobody is told if you delete it.")
                    Text("You do not have to do anything here. Ask your ally how this device is covered until the app is finished.")
                }
                Section("For developers: what this app can read") {
                    ForEach(readings + [.screenTime(screenTime.authorizationStatus)]) { reading in
                        VStack(alignment: .leading) {
                            Text(reading.name)
                            Text(reading.value)
                                .foregroundStyle(.secondary)
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
            }
            .navigationTitle("Vigil")
        }
        .task(id: scenePhase) {
            if scenePhase == .active {
                readings = await Reading.all()
            }
        }
    }
}
