import java.security.MessageDigest

plugins {
    java
}

group = "com.faze.burp"
version = rootProject.file("VERSION").readText().trim().also {
    require(it.matches(Regex("""(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})"""))) {
        "VERSION must be major.minor.patch"
    }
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
    testLogging {
        events("failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

// Production (default) checks VERSION on master and locks the API URL.
// `-Pchannel=staging` checks the staging branch and stays locked to the official API.
// `-Pchannel=dev` or `-PcustomApiUrl=true` builds the local-test JAR and checks the dev branch.
val requestedChannel = (project.findProperty("channel") as String?)?.trim()?.lowercase()
val customApiUrl = requestedChannel == "dev"
        || (requestedChannel == null && (project.findProperty("customApiUrl") as String?) == "true")
val channel = when {
    customApiUrl -> "dev"
    requestedChannel == "staging" -> "staging"
    requestedChannel == null || requestedChannel == "prod" -> "prod"
    else -> error("channel must be prod, staging, or dev")
}
val updateBranch = when (channel) {
    "dev" -> "dev"
    "staging" -> "staging"
    else -> "master"
}
val jarSuffix = when (channel) {
    "dev" -> "-dev"
    "staging" -> "-staging"
    else -> ""
}

tasks.processResources {
    inputs.property("customApiUrl", customApiUrl)
    inputs.property("channel", channel)
    inputs.property("updateBranch", updateBranch)
    filesMatching("faze-build.properties") {
        expand(
            "customApiUrl" to customApiUrl.toString(),
            "version" to project.version.toString(),
            "channel" to channel,
            "updateBranch" to updateBranch,
        )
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
