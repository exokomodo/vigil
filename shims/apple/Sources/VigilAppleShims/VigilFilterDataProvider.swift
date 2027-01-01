// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Razor-thin macOS `NEFilterDataProvider` delegating 100% of TLS SNI, QUIC Initial,
// IP/port anti-bypass, and policy decisions to Rust (`vigil-ffi` -> `vigil-core`).

#if canImport(NetworkExtension)
import Foundation
import NetworkExtension

public final class VigilFilterDataProvider: NEFilterDataProvider {
    private let ffi = VigilFFI.shared
    private let store = VigilPolicyStore.shared
    private let missingPolicy = VigilMissingPolicySignal(provider: "NEFilterDataProvider")
    private let findings = VigilFindingReporter(provider: "NEFilterDataProvider")
    private let ffiErrors = VigilFFIErrorReporter(provider: "NEFilterDataProvider")

    /// Optional hook to queue tamper telemetry to the container app / daemon.
    public var onTamperSignal: ((String, String) -> Void)?

    public override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        store.configureFromMainBundleIfNeeded()
        if onTamperSignal == nil {
            onTamperSignal = VigilSharedTamperSink.defaultHook()
        }
        #if os(macOS)
        // Filter all outbound TCP/UDP sockets so Layer 2 SNI/QUIC and Layer 4 anti-bypass apply.
        let rule = NENetworkRule(
            remoteNetwork: nil,
            remotePrefix: 0,
            localNetwork: nil,
            localPrefix: 0,
            protocol: .any,
            direction: .outbound
        )
        let filterRule = NEFilterRule(networkRule: rule, action: .filterData)
        // The default action covers what the rule leaves out: inbound connections, which the policy
        // does not describe.
        let settings = NEFilterSettings(rules: [filterRule], defaultAction: .allow)
        apply(settings, completionHandler: completionHandler)
        #else
        // iOS has no filter settings: it passes every flow to handleNewFlow.
        completionHandler(nil)
        #endif
    }

    public override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    public override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let snap = store.snapshot() else {
            // Nothing is let through while there is no policy. The policy arrives over XPC, which is
            // not a network flow, and macOS never sends loopback traffic here.
            missingPolicy.report(to: onTamperSignal)
            return .drop()
        }
        if let socketFlow = flow as? NEFilterSocketFlow {
            return verdict(forNew: socketFlow, snap: snap)
        }
        #if os(iOS)
        // WebKit traffic. The type does not exist on macOS, where browsers use socket flows.
        if let browserFlow = flow as? NEFilterBrowserFlow {
            return verdict(forNew: browserFlow, snap: snap)
        }
        #endif
        return .drop()
    }

    private func verdict(
        forNew flow: NEFilterSocketFlow,
        snap: VigilPolicyStore.Snapshot
    ) -> NEFilterNewFlowVerdict {
        // Inspect first outbound bytes (TLS ClientHello / QUIC Initial).
        let inspectOutbound = NEFilterNewFlowVerdict.filterDataVerdict(
            withFilterInbound: false,
            peekInboundBytes: 0,
            filterOutbound: true,
            peekOutboundBytes: Self.peekStepBytes
        )
        guard let (dstIP, dstPort) = extractEndpoint(flow.remoteEndpoint) else {
            // The system may not know the endpoint until data flows, so decide in handleOutboundData.
            return inspectOutbound
        }

        do {
            let decision = try ffi.evaluateSNI(
                policyJSON: snap.policyJSON,
                grantsJSON: snap.grantsJSON,
                grantUsesJSON: snap.grantUsesJSON,
                offlineOpeningJSON: snap.offlineOpeningJSON,
                payload: nil,
                hostname: flow.remoteHostname,
                dstIP: dstIP,
                dstPort: dstPort,
                isUDP: flow.socketProtocol == IPPROTO_UDP,
                listsBlkB64: snap.listsBlkB64,
                listsBlkPath: snap.listsBlkPath,
                trustedNow: snap.trustedNow,
                clockTampered: snap.clockTampered
            )
            findings.report(kind: decision.tamperKind, detail: decision.reason, to: onTamperSignal)

            guard decision.action == "allow" else {
                return .drop()
            }
            return dstPort == 443 || dstPort == 8443 ? inspectOutbound : .allow()
        } catch {
            // Fail closed on unexpected FFI errors for external connections.
            ffiErrors.report(error, during: .connection, to: onTamperSignal)
            return .drop()
        }
    }

    #if os(iOS)
    /// Allow a browser flow only when Rust allows both its host, as for a socket flow, and its URL.
    private func verdict(
        forNew flow: NEFilterBrowserFlow,
        snap: VigilPolicyStore.Snapshot
    ) -> NEFilterNewFlowVerdict {
        guard let url = flow.url, let host = url.host, !host.isEmpty,
              let dstPort = UInt16(exactly: url.port ?? (url.scheme?.lowercased() == "http" ? 80 : 443))
        else {
            return .drop()
        }

        do {
            let hostDecision = try ffi.evaluateSNI(
                policyJSON: snap.policyJSON,
                grantsJSON: snap.grantsJSON,
                grantUsesJSON: snap.grantUsesJSON,
                offlineOpeningJSON: snap.offlineOpeningJSON,
                hostname: host,
                dstPort: dstPort,
                listsBlkB64: snap.listsBlkB64,
                listsBlkPath: snap.listsBlkPath,
                trustedNow: snap.trustedNow,
                clockTampered: snap.clockTampered
            )
            findings.report(kind: hostDecision.tamperKind, detail: hostDecision.reason, to: onTamperSignal)
            guard hostDecision.action == "allow" else {
                return .drop()
            }
            let urlDecision = try ffi.evaluateURL(
                policyJSON: snap.policyJSON,
                grantsJSON: snap.grantsJSON,
                grantUsesJSON: snap.grantUsesJSON,
                offlineOpeningJSON: snap.offlineOpeningJSON,
                url: url.absoluteString,
                listsBlkB64: snap.listsBlkB64,
                listsBlkPath: snap.listsBlkPath,
                trustedNow: snap.trustedNow,
                clockTampered: snap.clockTampered
            )
            findings.report(kind: urlDecision.tamperKind, detail: urlDecision.reason, to: onTamperSignal)
            return urlDecision.allowed ? .allow() : .drop()
        } catch {
            ffiErrors.report(error, during: .url, to: onTamperSignal)
            return .drop()
        }
    }
    #endif

    public override func handleOutboundData(
        from flow: NEFilterFlow,
        readBytesStartOffset offset: Int,
        readBytes: Data
    ) -> NEFilterDataVerdict {
        guard let snap = store.snapshot() else {
            missingPolicy.report(to: onTamperSignal)
            return .drop()
        }
        // No verdict here passes part of a flow, so undecided data always starts at offset 0.
        guard offset == 0, let socketFlow = flow as? NEFilterSocketFlow,
              let (dstIP, dstPort) = extractEndpoint(socketFlow.remoteEndpoint)
        else {
            return .drop()
        }

        do {
            let decision = try ffi.evaluateSNI(
                policyJSON: snap.policyJSON,
                grantsJSON: snap.grantsJSON,
                grantUsesJSON: snap.grantUsesJSON,
                offlineOpeningJSON: snap.offlineOpeningJSON,
                payload: readBytes,
                hostname: socketFlow.remoteHostname,
                dstIP: dstIP,
                dstPort: dstPort,
                isUDP: socketFlow.socketProtocol == IPPROTO_UDP,
                listsBlkB64: snap.listsBlkB64,
                listsBlkPath: snap.listsBlkPath,
                trustedNow: snap.trustedNow,
                clockTampered: snap.clockTampered
            )
            findings.report(kind: decision.tamperKind, detail: decision.reason, to: onTamperSignal)

            switch decision.action {
            case "allow":
                return .allow()
            case "need_more_data":
                // needRules() exists only on iOS. Asking to peek further holds the flow and
                // calls back with more bytes on both platforms. A flow that never becomes
                // decidable is dropped once the cap is reached.
                guard readBytes.count < Self.maxPeekBytes else {
                    return .drop()
                }
                return NEFilterDataVerdict(passBytes: 0, peekBytes: readBytes.count + Self.peekStepBytes)
            default:
                return .drop()
            }
        } catch {
            ffiErrors.report(error, during: .connection, to: onTamperSignal)
            return .drop()
        }
    }

    /// The flow ended its outbound data while a decision still needed more of it.
    public override func handleOutboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict {
        return .drop()
    }

    private static let peekStepBytes = 2048
    private static let maxPeekBytes = 16384

    private func extractEndpoint(_ endpoint: NWEndpoint?) -> (String, UInt16)? {
        guard let hostEndpoint = endpoint as? NWHostEndpoint, let port = UInt16(hostEndpoint.port) else {
            return nil
        }
        return (hostEndpoint.hostname, port)
    }
}
#endif
