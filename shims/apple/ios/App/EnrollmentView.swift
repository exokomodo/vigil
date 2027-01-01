// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Enrollment confirmation sheet: parses an enrollment link, QR payload, or console `setup.vigil`
// text and displays the pinned server and keys for visual comparison before enrolling.

import SwiftUI
import VigilAppleShims

struct EnrollmentView: View {
    @ObservedObject var model: VigilAppModel
    @Environment(\.dismiss) private var dismiss
    @State private var inputText = ""

    private var parsedResult: Result<VigilEnrollmentConfig, Error>? {
        let trimmed = inputText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return Result { try VigilEnrollmentConfig.parse(trimmed) }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text("Paste an enrollment link, QR payload, or the settings text from your ally's Vigil console.")
                        .foregroundStyle(VigilTheme.secondaryInk)
                    TextEditor(text: $inputText)
                        .font(.system(.footnote, design: .monospaced))
                        .frame(minHeight: 120)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                } header: {
                    Text("Enrollment settings")
                }

                if let parsedResult {
                    switch parsedResult {
                    case .success(let config):
                        Section("Compare these keys with your ally") {
                            LabeledContent("Server", value: config.serverURL)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Moderator public key")
                                    .font(.caption)
                                    .foregroundStyle(VigilTheme.secondaryInk)
                                Text(config.moderatorPkB64)
                                    .font(.system(.caption, design: .monospaced))
                                    .textSelection(.enabled)
                            }
                            if !config.releaseHolders.isEmpty {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("Additional release holders (\(config.releaseHolders.count))")
                                        .font(.caption)
                                        .foregroundStyle(VigilTheme.secondaryInk)
                                    ForEach(config.releaseHolders, id: \.self) { holder in
                                        Text(holder)
                                            .font(.system(.caption, design: .monospaced))
                                            .textSelection(.enabled)
                                    }
                                }
                            }
                            LabeledContent("Release threshold", value: "\(config.releaseThreshold) of \(config.holderKeys.count)")
                        }
                    case .failure(let error):
                        Section {
                            Text(error.localizedDescription)
                                .foregroundStyle(VigilTheme.danger)
                        }
                    }
                }

                if let errorMessage = model.errorMessage {
                    Section {
                        Text(errorMessage)
                            .foregroundStyle(VigilTheme.danger)
                    }
                }

                Section {
                    Button {
                        Task {
                            _ = await model.enroll(rawInput: inputText)
                        }
                    } label: {
                        HStack {
                            Spacer()
                            if model.isBusy {
                                ProgressView()
                            } else {
                                Text("Enroll This Device")
                                    .fontWeight(.semibold)
                            }
                            Spacer()
                        }
                    }
                    .disabled(model.isBusy || (try? parsedResult?.get()) == nil)
                }
            }
            .navigationTitle("Enroll Device")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        dismiss()
                    }
                }
            }
            .onAppear {
                if inputText.isEmpty && !model.pendingEnrollmentInput.isEmpty {
                    inputText = model.pendingEnrollmentInput
                }
            }
        }
    }
}
