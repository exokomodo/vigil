// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// App module Gradle build script for the razor-thin Vigil Android Device Owner + VpnService shim.
// Links prebuilt `libvigil_ffi.so` (`arm64-v8a`, `armeabi-v7a`, `x86_64`) from `crates/vigil-ffi`.

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.exokomodo.vigil"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.exokomodo.vigil"
        minSdk = 29
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    sourceSets {
        getByName("main") {
            jniLibs.srcDirs("src/main/jniLibs")
        }
    }
}

dependencies {
    // JNA binding to the C ABI exported by `crates/vigil-ffi` (`libvigil_ffi.so`).
    implementation("net.java.dev.jna:jna:5.15.0@aar")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
}
