import org.gradle.api.GradleException

plugins {
    kotlin("jvm")
    `java-test-fixtures`
}

kotlin {
    jvmToolchain(21)
}

val nativeDir = rootProject.file("morph-native")
val nativeReleaseLib = nativeDir.resolve("target/release/${System.mapLibraryName("morph_native")}")

val buildNativeCore by tasks.registering(Exec::class) {
    group = "build"
    description = "Compile morph-native 64-bit shared library with cargo-auditable metadata and locked dependencies."
    workingDir = nativeDir
    inputs.file(nativeDir.resolve("Cargo.toml"))
    inputs.file(nativeDir.resolve("Cargo.lock"))
    inputs.file(nativeDir.resolve("build.rs"))
    inputs.file(nativeDir.resolve("exports.map"))
    inputs.dir(nativeDir.resolve("src"))
    outputs.file(nativeReleaseLib)

    doFirst {
        val osArch = System.getProperty("os.arch").lowercase()
        if (osArch !in setOf("amd64", "x86_64", "aarch64", "arm64")) {
            throw GradleException("Morph Native Core requires a 64-bit architecture, got: $osArch")
        }
    }

    commandLine("cargo", "auditable", "build", "--release", "--locked")
}

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.79")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.79")
    implementation("com.android.tools.build:apksig:8.8.0")
    implementation("io.github.reandroid:ARSCLib:1.4.0")
    implementation("com.android.tools.smali:smali-dexlib2:3.0.9")
    implementation("org.ow2.asm:asm:9.7.1")

    // Synthetic Target APKs, Patch Bundles, and Patches shared with morph-cli tests.
    testFixturesImplementation("org.bouncycastle:bcpkix-jdk18on:1.79")
    testFixturesImplementation("com.android.tools.build:apksig:8.8.0")
    testFixturesImplementation("io.github.reandroid:ARSCLib:1.4.0")
    testFixturesImplementation("com.android.tools.smali:smali-dexlib2:3.0.9")

    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.11.4")
}

tasks.named<Test>("test") {
    dependsOn(buildNativeCore)
    systemProperty("morph.native.library.path", nativeReleaseLib.absolutePath)
    systemProperty("morph.workspace.root", rootProject.projectDir.absolutePath)
}
