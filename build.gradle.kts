import java.security.MessageDigest

plugins {
    java
}

group = "com.faze.burp"
version = "1.0.0"

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(21))
    }
}

repositories {
    mavenCentral()
}

dependencies {
    compileOnly("net.portswigger.burp.extensions:montoya-api:2026.7")
    implementation("com.google.code.gson:gson:2.13.1")

    testImplementation("net.portswigger.burp.extensions:montoya-api:2026.7")
    testImplementation(platform("org.junit:junit-bom:5.13.4"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
    options.release.set(21)
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Xlint:-serial", "-Xlint:-this-escape", "-Werror"))
}

tasks.test {
    useJUnitPlatform()
    systemProperty("contracts.dir", rootProject.file("contracts").absolutePath)
    testLogging {
        events("failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

// Production (default): API URL fixed to the official FAZE API. `-PcustomApiUrl=true` builds a
// separate "-dev" JAR for local testing whose login form lets the URL be edited.
val customApiUrl = (project.findProperty("customApiUrl") as String?) == "true"

tasks.processResources {
    inputs.property("customApiUrl", customApiUrl)
    filesMatching("faze-build.properties") {
        expand(
            "customApiUrl" to customApiUrl.toString(),
            "version" to project.version.toString(),
        )
    }
}

tasks.jar {
    archiveFileName.set("faze-burp-extension-${project.version}${if (customApiUrl) "-dev" else ""}.jar")
    manifest {
        attributes(
            "Implementation-Title" to "FAZE Burp Suite Extension",
            "Implementation-Version" to project.version,
        )
    }
    from(configurations.runtimeClasspath.get().map { if (it.isDirectory) it else zipTree(it) }) {
        exclude("META-INF/*.SF", "META-INF/*.DSA", "META-INF/*.RSA", "META-INF/versions/**", "module-info.class")
    }
    from(rootProject.file("NOTICE"))
    from(rootProject.file("LICENSE-THIRD-PARTY.md"))
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
}

val sha256 by tasks.registering {
    dependsOn(tasks.jar)
    val jarFile = tasks.jar.flatMap { it.archiveFile }
    outputs.file(jarFile.map { File(it.asFile.path + ".sha256") })
    doLast {
        val file = jarFile.get().asFile
        val digest = MessageDigest.getInstance("SHA-256").digest(file.readBytes())
        val hex = digest.joinToString("") { "%02x".format(it) }
        File(file.path + ".sha256").writeText("$hex  ${file.name}\n")
        println("SHA-256 $hex  ${file.name}")
    }
}

tasks.build { dependsOn(sha256) }
