plugins {
    kotlin("jvm") version "2.1.20" apply false
}

allprojects {
    group = "app.morph"
    version = "0.1.0"
}

subprojects {
    tasks.withType<Test>().configureEach {
        useJUnitPlatform()
        testLogging {
            events("passed", "skipped", "failed")
        }
    }
}
