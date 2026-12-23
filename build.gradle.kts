import java.security.MessageDigest

plugins {
    java
}

group = "com.faze.burp"
/** Version of the contract between the installed loader and later FAZE versions, see CoreRunner and UpdateHost. */
val loader = 1

// The git tag is the version. The release workflow passes it as -PreleaseVersion=1.0.3 or 1.0.3-dev.1; only such a
// JAR updates itself. A local build is named after the last tag.
val releaseVersion = (project.findProperty("releaseVersion") as String?)?.trim()
val number = "(0|[1-9][0-9]{0,5})"
val versionFormat = Regex("""($number\.$number\.$number)(-(dev|staging)\.[1-9][0-9]{0,5})?""")
val lastTag = runCatching {
    providers.exec {
        commandLine("git", "describe", "--tags", "--abbrev=0", "--match", "v[0-9]*")
        isIgnoreExitValue = true
    }.standardOutput.asText.get().trim().removePrefix("v")
}.getOrDefault("")

version = if (releaseVersion != null) {
    require(versionFormat.matches(releaseVersion)) { "releaseVersion must be 1.0.3, 1.0.3-dev.1 or 1.0.3-staging.1" }
    releaseVersion
} else {
    versionFormat.matchEntire(lastTag)?.groupValues?.get(1) ?: "0.0.0"
}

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
    // The loader tests start this JAR the way an installed loader starts a downloaded version.
    dependsOn(tasks.jar)
    systemProperty("extension.jar", tasks.jar.get().archiveFile.get().asFile.absolutePath)
    // A release build looks for updates in the home folder; tests must not use the real one.
    systemProperty("user.home", temporaryDir.absolutePath)
    testLogging {
        events("failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

// Production (default) and `-Pchannel=staging` lock the API URL. `-Pchannel=dev` or `-PcustomApiUrl=true` builds
// the local-test JAR with an editable URL. A release takes its channel from its version.
val requestedChannel = (project.findProperty("channel") as String?)?.trim()?.lowercase()
val channel = when {
    releaseVersion != null -> versionFormat.matchEntire(releaseVersion)!!.groupValues.last().ifEmpty { "prod" }.also {
        require(requestedChannel == null || requestedChannel == it) { "releaseVersion $releaseVersion is channel $it" }
    }
    requestedChannel != null -> requestedChannel
    (project.findProperty("customApiUrl") as String?) == "true" -> "dev"
    else -> "prod"
}
require(channel in listOf("prod", "staging", "dev")) { "channel must be prod, staging, or dev" }
val customApiUrl = channel == "dev"
val jarSuffix = if (releaseVersion != null || channel == "prod") "" else "-$channel"

tasks.processResources {
    val values = mapOf(
        "customApiUrl" to customApiUrl.toString(),
        "version" to project.version.toString(),
        "channel" to channel,
        "release" to (releaseVersion != null).toString(),
        "loader" to loader.toString(),
    )
    inputs.properties(values)
    filesMatching("faze-build.properties") {
        expand(values)
    }
}

tasks.jar {
    archiveFileName.set("faze-burp-extension-${project.version}${jarSuffix}.jar")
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
