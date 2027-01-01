// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Razor-thin iOS/iPadOS Tier 1 `NEPacketTunnelProvider` local VPN shim.
// Extracts IPv4/IPv6 UDP/53 DNS and TCP/UDP/443 TLS/QUIC metadata from TUN packets
// and delegates 100% of filtering, `lists.blk` matching, SafeSearch rewriting, ECH stripping,
// and anti-bypass decisions to Rust (`vigil-ffi` -> `vigil-core`).
//
// Memory discipline: keeps zero in-Swift domain sets or regexes so the iOS Network
// Extension remains safely under Apple's strict `< 20 MB` process memory limit.

#if canImport(NetworkExtension)
import Foundation
import NetworkExtension

/// Parsed outer L3/L4 packet metadata forwarded to `VigilFFI`.
private struct ParsedTransportPacket {
    let ipVersion: UInt8
    let dstIP: String
    let srcIPBytes: Data
    let dstIPBytes: Data
    let srcPort: UInt16
    let dstPort: UInt16
    let isUDP: Bool
    let payload: Data
}

public final class VigilPacketTunnelProvider: NEPacketTunnelProvider {
    private let ffi = VigilFFI.shared
    private let store = VigilPolicyStore.shared
    private let missingPolicy = VigilMissingPolicySignal(provider: "NEPacketTunnelProvider")
    private let findings = VigilFindingReporter(provider: "NEPacketTunnelProvider")
    private let ffiErrors = VigilFFIErrorReporter(provider: "NEPacketTunnelProvider")
    private let unparsed = VigilUnparsedPacketReporter(provider: "NEPacketTunnelProvider")
    private var isRunning = false

    /// Optional hook to queue tamper telemetry (e.g., `VPN_LOCKDOWN_REVOKED`) to the container app / server.
    public var onTamperSignal: ((String, String) -> Void)?

    public override func startTunnel(
        options: [String: NSObject]? = nil,
        completionHandler: @escaping (Error?) -> Void
    ) {
        store.configureFromMainBundleIfNeeded()
        if onTamperSignal == nil {
            onTamperSignal = VigilSharedTamperSink.defaultHook()
        }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "198.18.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["198.18.0.2"], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(addresses: ["fd00:7669:6769:6c::2"], networkPrefixLengths: [128])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        settings.ipv6Settings = ipv6

        let dns = NEDNSSettings(servers: ["198.18.0.1"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        settings.mtu = 1400

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self, error == nil else {
                completionHandler(error)
                return
            }
            self.isRunning = true
            completionHandler(nil)
            self.readPacketLoop()
        }
    }

    public override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        isRunning = false
        if reason == .userInitiated || reason == .superceded || reason == .configurationDisabled {
            onTamperSignal?("VPN_LOCKDOWN_REVOKED", "NEPacketTunnelProvider stopped with reason \(reason.rawValue)")
        }
        completionHandler()
    }

    private func readPacketLoop() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self, self.isRunning else { return }
            for (packet, proto) in zip(packets, protocols) {
                self.inspectOutboundPacket(packet, protocolFamily: proto)
            }
            self.readPacketLoop()
        }
    }

    private func inspectOutboundPacket(_ packet: Data, protocolFamily: NSNumber) {
        guard let snap = store.snapshot() else {
            missingPolicy.report(to: onTamperSignal)
            return
        }
        guard let parsed = Self.parseIPTransportPacket(packet) else {
            // Dropped, fail closed. This includes protocols other than TCP and UDP.
            unparsed.report(packet, to: onTamperSignal)
            return
        }

        // 1. UDP/53 DNS queries -> delegate 100% to `vigil_ffi_evaluate_dns_packet` (+ `lists.blk`).
        if parsed.isUDP && parsed.dstPort == 53 && !parsed.payload.isEmpty {
            do {
                let decision = try ffi.evaluateDNSPacket(
                    policyJSON: snap.policyJSON,
                    grantsJSON: snap.grantsJSON,
                    grantUsesJSON: snap.grantUsesJSON,
                    offlineOpeningJSON: snap.offlineOpeningJSON,
                    packet: parsed.payload,
                    listsBlkB64: snap.listsBlkB64,
                    listsBlkPath: snap.listsBlkPath,
                    trustedNow: snap.trustedNow,
                    clockTampered: snap.clockTampered
                )
                findings.report(kind: decision.tamperKind, detail: decision.reason, to: onTamperSignal)
                if (decision.action == "block" || decision.action == "rewrite_safesearch"),
                   let b64 = decision.responsePacketB64,
                   let dnsReply = Data(base64Encoded: b64),
                   let ipReply = Self.wrapUDPReply(for: parsed, udpPayload: dnsReply)
                {
                    packetFlow.writePackets([ipReply], withProtocols: [protocolFamily])
                }
            } catch {
                // Fail closed: drop erroring DNS queries rather than leaking upstream.
                ffiErrors.report(error, during: .dnsQuery, to: onTamperSignal)
            }
            return
        }

        // 2. TCP/UDP/443 (TLS ClientHello / QUIC Initial) and anti-bypass ports (DoT 853, VPN, DoH IPs).
        do {
            let decision = try ffi.evaluateSNI(
                policyJSON: snap.policyJSON,
                grantsJSON: snap.grantsJSON,
                grantUsesJSON: snap.grantUsesJSON,
                offlineOpeningJSON: snap.offlineOpeningJSON,
                payload: parsed.payload.isEmpty ? nil : parsed.payload,
                hostname: nil,
                dstIP: parsed.dstIP,
                dstPort: parsed.dstPort,
                isUDP: parsed.isUDP,
                listsBlkB64: snap.listsBlkB64,
                listsBlkPath: snap.listsBlkPath,
                trustedNow: snap.trustedNow,
                clockTampered: snap.clockTampered
            )
            findings.report(kind: decision.tamperKind, detail: decision.reason, to: onTamperSignal)
            // If `decision.action == "block"`, packet is dropped silently (fail closed).
            // Allowed flows are forwarded by the host tunnel transport socket layer.
        } catch {
            // Fail closed on FFI errors.
            ffiErrors.report(error, during: .connection, to: onTamperSignal)
        }
    }

    /// Minimal zero-policy IPv4/IPv6 + TCP/UDP header framer to extract payload bytes for `VigilFFI`.
    private static func parseIPTransportPacket(_ data: Data) -> ParsedTransportPacket? {
        guard !data.isEmpty else { return nil }
        let version = data[data.startIndex] >> 4

        if version == 4 {
            guard data.count >= 20 else { return nil }
            let ihl = Int(data[data.startIndex] & 0x0F) * 4
            guard ihl >= 20, data.count >= ihl + 8 else { return nil }
            let proto = data[data.startIndex + 9]
            let srcBytes = data.subdata(in: (data.startIndex + 12)..<(data.startIndex + 16))
            let dstBytes = data.subdata(in: (data.startIndex + 16)..<(data.startIndex + 20))
            let dstIP = "\(dstBytes[0]).\(dstBytes[1]).\(dstBytes[2]).\(dstBytes[3])"
            return parseL4(
                ipVersion: 4,
                proto: proto,
                l4Offset: data.startIndex + ihl,
                data: data,
                srcIPBytes: srcBytes,
                dstIPBytes: dstBytes,
                dstIP: dstIP
            )
        }

        if version == 6 {
            guard data.count >= 48 else { return nil }
            let nextHeader = data[data.startIndex + 6]
            let srcBytes = data.subdata(in: (data.startIndex + 8)..<(data.startIndex + 24))
            let dstBytes = data.subdata(in: (data.startIndex + 24)..<(data.startIndex + 40))
            let dstIP = formatIPv6(dstBytes)
            return parseL4(
                ipVersion: 6,
                proto: nextHeader,
                l4Offset: data.startIndex + 40,
                data: data,
                srcIPBytes: srcBytes,
                dstIPBytes: dstBytes,
                dstIP: dstIP
            )
        }

        return nil
    }

    private static func parseL4(
        ipVersion: UInt8,
        proto: UInt8,
        l4Offset: Int,
        data: Data,
        srcIPBytes: Data,
        dstIPBytes: Data,
        dstIP: String
    ) -> ParsedTransportPacket? {
        // 17 = UDP, 6 = TCP
        if proto == 17 {
            guard data.count >= l4Offset + 8 else { return nil }
            let srcPort = readUInt16BE(data, at: l4Offset)
            let dstPort = readUInt16BE(data, at: l4Offset + 2)
            let payload = data.subdata(in: (l4Offset + 8)..<data.endIndex)
            return ParsedTransportPacket(
                ipVersion: ipVersion,
                dstIP: dstIP,
                srcIPBytes: srcIPBytes,
                dstIPBytes: dstIPBytes,
                srcPort: srcPort,
                dstPort: dstPort,
                isUDP: true,
                payload: payload
            )
        }

        if proto == 6 {
            guard data.count >= l4Offset + 20 else { return nil }
            let srcPort = readUInt16BE(data, at: l4Offset)
            let dstPort = readUInt16BE(data, at: l4Offset + 2)
            let dataOffset = Int((data[l4Offset + 12] >> 4) & 0x0F) * 4
            guard dataOffset >= 20, data.count >= l4Offset + dataOffset else { return nil }
            let payload = data.subdata(in: (l4Offset + dataOffset)..<data.endIndex)
            return ParsedTransportPacket(
                ipVersion: ipVersion,
                dstIP: dstIP,
                srcIPBytes: srcIPBytes,
                dstIPBytes: dstIPBytes,
                srcPort: srcPort,
                dstPort: dstPort,
                isUDP: false,
                payload: payload
            )
        }

        return nil
    }

    /// Construct a minimal IPv4 UDP reply packet swapping src/dst endpoints for synthetic DNS answers.
    private static func wrapUDPReply(for query: ParsedTransportPacket, udpPayload: Data) -> Data? {
        guard query.ipVersion == 4, query.srcIPBytes.count == 4, query.dstIPBytes.count == 4 else {
            return nil
        }
        let udpLen = 8 + udpPayload.count
        let totalLen = 20 + udpLen
        guard totalLen <= Int(UInt16.max) else { return nil }

        var ip = Data(count: totalLen)
        ip[0] = 0x45 // IPv4, IHL=5
        ip[2] = UInt8((totalLen >> 8) & 0xFF)
        ip[3] = UInt8(totalLen & 0xFF)
        ip[8] = 64 // TTL
        ip[9] = 17 // UDP
        ip.replaceSubrange(12..<16, with: query.dstIPBytes)
        ip.replaceSubrange(16..<20, with: query.srcIPBytes)

        let ipChecksum = internetChecksum(ip.subdata(in: 0..<20))
        ip[10] = UInt8((ipChecksum >> 8) & 0xFF)
        ip[11] = UInt8(ipChecksum & 0xFF)

        // UDP header (checksum 0 is valid for IPv4 UDP)
        ip[20] = UInt8((query.dstPort >> 8) & 0xFF)
        ip[21] = UInt8(query.dstPort & 0xFF)
        ip[22] = UInt8((query.srcPort >> 8) & 0xFF)
        ip[23] = UInt8(query.srcPort & 0xFF)
        ip[24] = UInt8((udpLen >> 8) & 0xFF)
        ip[25] = UInt8(udpLen & 0xFF)
        ip.replaceSubrange(28..<totalLen, with: udpPayload)
        return ip
    }

    private static func internetChecksum(_ bytes: Data) -> UInt16 {
        var sum: UInt32 = 0
        var idx = bytes.startIndex
        while idx + 1 < bytes.endIndex {
            sum += UInt32(bytes[idx]) << 8 | UInt32(bytes[idx + 1])
            idx += 2
        }
        if idx < bytes.endIndex {
            sum += UInt32(bytes[idx]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return ~UInt16(sum & 0xFFFF)
    }

    private static func readUInt16BE(_ data: Data, at offset: Int) -> UInt16 {
        return (UInt16(data[offset]) << 8) | UInt16(data[offset + 1])
    }

    private static func formatIPv6(_ bytes: Data) -> String {
        var groups: [String] = []
        groups.reserveCapacity(8)
        for i in stride(from: 0, to: 16, by: 2) {
            let val = (UInt16(bytes[bytes.startIndex + i]) << 8) | UInt16(bytes[bytes.startIndex + i + 1])
            groups.append(String(val, radix: 16))
        }
        return groups.joined(separator: ":")
    }
}
#endif
