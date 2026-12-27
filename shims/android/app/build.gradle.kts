// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// App module Gradle build script for the razor-thin Vigil Android Device Owner + VpnService shim.
// Links prebuilt `libvigil_ffi.so` (`arm64-v8a`, `armeabi-v7a`, `x86_64`) from `crates/vigil-ffi`.

import org.gradle.process.ExecOperations
import javax.inject.Inject

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.exokomodo.vigil"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.exokomodo.vigil"
        // The Android Keystore has Ed25519 from here on, and the device key needs it.
        minSdk = 33
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        // For `make test/e2e/android` only. It hands over the settings, and scripts/e2e/android.bash checks the rest.
        testInstrumentationRunner = "com.exokomodo.vigil.e2e.HandOver"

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

    testOptions {
        // `android.util.Log` does nothing in the unit tests, instead of throwing.
        unitTests.isReturnDefaultValues = true
    }

    sourceSets {
        getByName("main") {
            jniLibs.srcDirs("src/main/jniLibs")
        }
    }
}

// `make build/shims/android/ffi` writes the libraries. An app without them could not call Rust.
val checkFfiLibraries by tasks.registering {
    val libraries = android.defaultConfig.ndk.abiFilters.map { file("src/main/jniLibs/$it/libvigil_ffi.so") }
    doLast {
        val missing = libraries.filterNot { it.exists() }
        check(missing.isEmpty()) { "Run make build/shims/android/ffi first. Missing: $missing" }
    }
}

// The app only. The unit tests load the library that Cargo built for this computer.
tasks.matching { it.name.startsWith("merge") && it.name.endsWith("NativeLibs") }.configureEach {
    dependsOn(checkFfiLibraries)
}

// Puts the licence texts of all that the app contains into its assets. A library without a text fails the build:
// see "Licences of dependencies" in CONTRIBUTING.md.
abstract class ThirdPartyLicenses @Inject constructor(private val exec: ExecOperations) : DefaultTask() {
    @get:Input
    abstract val libraries: SetProperty<String>

    @get:Input
    abstract val targets: ListProperty<String>

    @get:Internal
    abstract val repository: DirectoryProperty

    @get:OutputDirectory
    abstract val assets: DirectoryProperty

    @TaskAction
    fun write() {
        val output = assets.file("THIRD-PARTY-LICENSES.txt").get().asFile.path
        exec.exec {
            workingDir(repository)
            commandLine("node", "scripts/third-party-licenses.mjs", "--output", output, "--package", "vigil-ffi")
            args(targets.get().flatMap { listOf("--target", it) })
            args(libraries.get().flatMap { listOf("--maven", it) })
        }
    }
}

val rustTargets = mapOf(
    "arm64-v8a" to "aarch64-linux-android",
    "armeabi-v7a" to "armv7-linux-androideabi",
    "x86_64" to "x86_64-linux-android",
)

androidComponents.onVariants { variant ->
    val licenses = tasks.register<ThirdPartyLicenses>("${variant.name}ThirdPartyLicenses") {
        libraries.set(
            variant.runtimeConfiguration.incoming.artifacts.resolvedArtifacts.map { artifacts ->
                artifacts.map { it.id.componentIdentifier.displayName }.toSet()
            },
        )
        targets.set(android.defaultConfig.ndk.abiFilters.map(rustTargets::getValue))
        repository.set(file("$rootDir/../.."))
        // Gradle does not see what Cargo reads.
        outputs.upToDateWhen { false }
    }
    variant.sources.assets?.addGeneratedSourceDirectory(licenses, ThirdPartyLicenses::assets)
}

tasks.withType<Test>().configureEach {
    val target = System.getenv("CARGO_TARGET_DIR") ?: "$rootDir/../../target"
    val testdata = "$rootDir/../../crates/vigil-core/testdata/browser_grants_kat.json"
    systemProperty("jna.library.path", "$target/debug")
    systemProperty("vigil.testdata", testdata)
    systemProperty("vigil.sources", file("src/main/kotlin").path)
    inputs.files(testdata, fileTree("$target/debug") { include("libvigil_ffi.*") })
}

dependencies {
    // JNA binding to the C ABI exported by `crates/vigil-ffi` (`libvigil_ffi.so`).
    implementation("net.java.dev.jna:jna:5.15.0@aar")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    // Only for the unit tests, which run on a computer. None of these is in the app.
    testImplementation("junit:junit:4.13.2")
    // Android's own `org.json` and the native half of JNA for computers.
    testImplementation("org.json:json:20250517")
    testImplementation("net.java.dev.jna:jna:5.15.0")
}
