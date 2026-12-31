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
            dependencies: ["VigilMenuCommand", "VigilMenuText"],
            path: "Sources/VigilMenuBar"
        ),
        // How the menu bar app asks the daemon, with a time limit.
        .target(
            name: "VigilMenuCommand",
            path: "Sources/VigilMenuCommand"
        ),
        // The words of the menu bar app, which the tests read without starting it.
        .target(
            name: "VigilMenuText",
            path: "Sources/VigilMenuText"
        ),
        .testTarget(
            name: "VigilAppleShimsTests",
            dependencies: ["VigilAppleShims"],
            path: "Tests/VigilAppleShimsTests"
        ),
        .testTarget(
            name: "VigilMenuCommandTests",
            dependencies: ["VigilMenuCommand"],
            path: "Tests/VigilMenuCommandTests"
        ),
        .testTarget(
            name: "VigilMenuTextTests",
            dependencies: ["VigilMenuText"],
            path: "Tests/VigilMenuTextTests"
        ),
    ]
)
