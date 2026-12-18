// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Root Gradle settings for the razor-thin Vigil Android Kotlin shim (`shims/android`).
// All policy, cryptographic, DNS/SNI/QUIC, blocklist, and offline break-glass logic
// lives strictly in Rust (`crates/vigil-core` via `libvigil_ffi.so`).

pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "VigilAndroidShims"
include(":app")
