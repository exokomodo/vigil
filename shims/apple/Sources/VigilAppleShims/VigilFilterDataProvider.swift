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

    public override func startFilter(completionHandler: @escaping (Error?) -> Void) {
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
        guard let socketFlow = flow as? NEFilterSocketFlow else {
            return .allow()
        }
        guard let snap = store.snapshot() else {
            // Policy not yet pushed over XPC; allow loopback/control-plane bootstrap.
            return .allow()
        }

        let (dstIP, dstPort) = extractEndpoint(socketFlow.remoteEndpoint)
        let isUDP = socketFlow.socketProtocol == IPPROTO_UDP
        let hostname = socketFlow.remoteHostname

        do {
            let decision = try ffi.evaluateSNI(
                policyJSON: snap.policyJSON,
                grantsJSON: snap.grantsJSON,
                payload: nil,
                hostname: hostname,
                dstIP: dstIP,
                dstPort: dstPort,
                isUDP: isUDP,
                trustedNow: snap.trustedNow,
                clockTampered: snap.clockTampered
            )

            if decision.action == "block" {
                return .drop()
            }

            // Inspect first outbound bytes (TLS ClientHello / QUIC Initial) on 443/8443 when needed.
            if dstPort == 443 || dstPort == 8443 {
                return .filterDataVerdict(
                    withFilterInbound: false,
                    peekInboundBytes: 0,
                    filterOutbound: true,
                    peekOutboundBytes: 2048
                )
            }
            return .allow()
        } catch {
            // Fail closed on unexpected FFI errors for external connections.
            return .drop()
        }
    }

    public override func handleOutboundData(
        from flow: NEFilterFlow,
        readBytesStartOffset offset: Int,
        readBytes: Data
    ) -> NEFilterDataVerdict {
        guard offset == 0, let socketFlow = flow as? NEFilterSocketFlow, let snap = store.snapshot() else {
            return .allow()
        }

        let (dstIP, dstPort) = extractEndpoint(socketFlow.remoteEndpoint)
        let isUDP = socketFlow.socketProtocol == IPPROTO_UDP

        do {
            let decision = try ffi.evaluateSNI(
                policyJSON: snap.policyJSON,
                grantsJSON: snap.grantsJSON,
                payload: readBytes,
                hostname: socketFlow.remoteHostname,
                dstIP: dstIP,
                dstPort: dstPort,
                isUDP: isUDP,
                trustedNow: snap.trustedNow,
                clockTampered: snap.clockTampered
            )

            switch decision.action {
            case "block":
                return .drop()
            case "need_more_data":
                // needRules() exists only on iOS. Asking to peek further holds the flow and
                // calls back with more bytes on both platforms. A flow that never becomes
                // decidable is dropped once the cap is reached.
                guard readBytes.count < Self.maxPeekBytes else {
                    return .drop()
                }
                return NEFilterDataVerdict(passBytes: 0, peekBytes: readBytes.count + Self.peekStepBytes)
            default:
                return .allow()
            }
        } catch {
            return .drop()
        }
    }

    private static let peekStepBytes = 2048
    private static let maxPeekBytes = 16384

    private func extractEndpoint(_ endpoint: NWEndpoint?) -> (String?, UInt16) {
        guard let hostEndpoint = endpoint as? NWHostEndpoint else {
            return (nil, 0)
        }
        let port = UInt16(hostEndpoint.port) ?? 0
        return (hostEndpoint.hostname, port)
    }
}
#endif
