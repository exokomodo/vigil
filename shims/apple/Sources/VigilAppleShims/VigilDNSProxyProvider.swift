// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Razor-thin macOS `NEDNSProxyProvider` delegating 100% of DNS query filtering,
// SafeSearch CNAME rewriting, CNAME-cloaking inspection, and HTTPS/SVCB ECH stripping
// to Rust (`vigil-ffi` -> `vigil-core`).

#if canImport(NetworkExtension)
import Foundation
import NetworkExtension

public final class VigilDNSProxyProvider: NEDNSProxyProvider {
    private let ffi = VigilFFI.shared
    private let store = VigilPolicyStore.shared
    private let missingPolicy = VigilMissingPolicySignal(provider: "NEDNSProxyProvider")
    private let findings = VigilFindingReporter(provider: "NEDNSProxyProvider")
    private let ffiErrors = VigilFFIErrorReporter(provider: "NEDNSProxyProvider")

    /// Optional hook to queue tamper telemetry to the container app / daemon.
    public var onTamperSignal: ((String, String) -> Void)?

    public override func startProxy(
        options: [String: Any]? = nil,
        completionHandler: @escaping (Error?) -> Void
    ) {
        completionHandler(nil)
    }

    public override func stopProxy(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        completionHandler()
    }

    public override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard let udpFlow = flow as? NEAppProxyUDPFlow else {
            // Returning false terminates the flow. It does not send it around the proxy.
            return false
        }
        udpFlow.open(withLocalEndpoint: nil) { [weak self] error in
            guard error == nil, let self else {
                udpFlow.closeReadWithError(error)
                udpFlow.closeWriteWithError(error)
                return
            }
            self.readNextDatagrams(from: udpFlow)
        }
        return true
    }

    private func readNextDatagrams(from flow: NEAppProxyUDPFlow) {
        flow.readDatagrams { [weak self] datagrams, endpoints, error in
            guard let self, error == nil, let datagrams, let endpoints else {
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }

            for (packet, endpoint) in zip(datagrams, endpoints) {
                self.handleDNSDatagram(packet, remoteEndpoint: endpoint, flow: flow)
            }
            self.readNextDatagrams(from: flow)
        }
    }

    private func handleDNSDatagram(
        _ packet: Data,
        remoteEndpoint: NWEndpoint,
        flow: NEAppProxyUDPFlow
    ) {
        guard let snap = store.snapshot() else {
            missingPolicy.report(to: onTamperSignal)
            return
        }

        do {
            let decision = try ffi.evaluateDNSPacket(
                policyJSON: snap.policyJSON,
                packet: packet,
                listsBlkB64: snap.listsBlkB64,
                trustedNow: snap.trustedNow,
                clockTampered: snap.clockTampered
            )
            findings.report(kind: decision.tamperKind, detail: decision.reason, to: onTamperSignal)

            // If Rust returned a synthetic block (NXDOMAIN) or SafeSearch CNAME rewrite,
            // write it immediately back to the requesting client flow.
            if (decision.action == "block" || decision.action == "rewrite_safesearch"),
               let b64 = decision.responsePacketB64,
               let responseBytes = Data(base64Encoded: b64)
            {
                flow.writeDatagrams([responseBytes], sentBy: [remoteEndpoint]) { _ in }
                return
            }

            // Any other answer that is not "allow" is dropped, including a block without a reply.
            guard decision.action == "allow" else {
                return
            }

            // Forward to configured upstream resolver and pass upstream responses
            // back through `ffi.evaluateDNSPacket` for CNAME-cloaking and ECH stripping.
            forwardToUpstreamAndFilterResponse(
                queryPacket: packet,
                remoteEndpoint: remoteEndpoint,
                snap: snap,
                flow: flow
            )
        } catch {
            // Fail closed: drop malformed/erroring queries without leaking upstream.
            ffiErrors.report(error, during: .dnsQuery, to: onTamperSignal)
        }
    }

    private func forwardToUpstreamAndFilterResponse(
        queryPacket: Data,
        remoteEndpoint: NWEndpoint,
        snap: VigilPolicyStore.Snapshot,
        flow: NEAppProxyUDPFlow
    ) {
        // Upstream UDP resolution routes through the trusted loopback/system resolver
        // and filters the returned DNS response bytes through `vigil_ffi_evaluate_dns_packet`
        // (which enforces CNAME cloaking defense and strips RFC 9460 ECH parameters).
        let session = createUDPSession(to: remoteEndpoint, from: nil)
        session.writeDatagram(queryPacket) { [weak self] writeErr in
            guard writeErr == nil, let self else {
                session.cancel()
                return
            }
            session.setReadHandler({ datagrams, readErr in
                defer { session.cancel() }
                guard readErr == nil, let response = datagrams?.first else { return }
                do {
                    let filtered = try self.ffi.evaluateDNSPacket(
                        policyJSON: snap.policyJSON,
                        packet: response,
                        listsBlkB64: snap.listsBlkB64,
                        trustedNow: snap.trustedNow,
                        clockTampered: snap.clockTampered
                    )
                    self.findings.report(
                        kind: filtered.tamperKind,
                        detail: filtered.reason,
                        to: self.onTamperSignal
                    )
                    if let rewrittenB64 = filtered.responsePacketB64,
                       let rewritten = Data(base64Encoded: rewrittenB64)
                    {
                        flow.writeDatagrams([rewritten], sentBy: [remoteEndpoint]) { _ in }
                    } else if filtered.action == "allow" {
                        flow.writeDatagrams([response], sentBy: [remoteEndpoint]) { _ in }
                    }
                } catch {
                    // Fail closed: the client gets no answer.
                    self.ffiErrors.report(error, during: .dnsResponse, to: self.onTamperSignal)
                }
            }, maxDatagrams: 1)
        }
    }
}
#endif
