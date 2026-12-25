plugins {
    kotlin("jvm")
    application
}

kotlin {
    jvmToolchain(21)
}

application {
    mainClass.set("app.morph.cli.MainKt")
}

dependencies {
    implementation(project(":morph-patcher"))

    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.11.4")
}

val nativeReleaseLib = rootProject.file("morph-native/target/release/${System.mapLibraryName("morph_native")}")

tasks.named<JavaExec>("run") {
    dependsOn(":morph-patcher:buildNativeCore")
    systemProperty("morph.native.library.path", nativeReleaseLib.absolutePath)
    systemProperty("morph.workspace.root", rootProject.projectDir.absolutePath)
}

tasks.named<Test>("test") {
    dependsOn(":morph-patcher:buildNativeCore", "installDist")
    systemProperty("morph.native.library.path", nativeReleaseLib.absolutePath)
    systemProperty("morph.workspace.root", rootProject.projectDir.absolutePath)
    systemProperty(
        "morph.cli.installDistDir",
        layout.buildDirectory.dir("install/${project.name}").get().asFile.absolutePath
    )
}
