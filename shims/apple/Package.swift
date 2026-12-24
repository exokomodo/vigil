// swift-tools-version: 5.9
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Razor-thin Swift Network System Extension shims for Vigil macOS (and future iOS).
// All policy, cryptographic, DNS/SNI/QUIC, URL-keyword, and anti-bypass decisions
// execute strictly in Rust (`vigil-core`) via `CVigilFFI` (`libvigil_ffi.a`).

import PackageDescription

let package = Package(
    name: "VigilAppleShims",
    platforms: [
        .macOS(.v13),
        .iOS(.v16),
    ],
    products: [
        .library(
            name: "VigilAppleShims",
            targets: ["VigilAppleShims"]
        ),
        .executable(
            name: "vigil-menubar",
            targets: ["VigilMenuBar"]
        ),
    ],
    targets: [
        .systemLibrary(
            name: "CVigilFFI",
            path: "include"
        ),
        .target(
            name: "VigilAppleShims",
            dependencies: ["CVigilFFI"],
            path: "Sources/VigilAppleShims",
            linkerSettings: [
                .unsafeFlags(["-L../../target/release", "-L../../target/debug"]),
                .linkedLibrary("vigil_ffi"),
            ]
        ),
        .executableTarget(
            name: "VigilMenuBar",
            dependencies: [],
            path: "Sources/VigilMenuBar"
        ),
        .testTarget(
            name: "VigilAppleShimsTests",
            dependencies: ["VigilAppleShims"],
            path: "Tests/VigilAppleShimsTests"
        ),
    ]
)
