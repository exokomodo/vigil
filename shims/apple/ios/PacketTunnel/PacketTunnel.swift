// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// The class that iOS starts is VigilPacketTunnelProvider in the Swift package, which Info.plist names. It drops all
// traffic without a verified policy, so nothing in this project turns it on.

import VigilAppleShims

/// Keeps the provider in the program: iOS looks it up by name, and no code here calls it.
let packetTunnelProvider = VigilPacketTunnelProvider.self
