import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.TaskAction
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import java.util.Properties

plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

abstract class GenerateNetworkSecurityConfigTask : DefaultTask() {
    @get:Input
    abstract val relayHost: Property<String>

    @get:Input
    abstract val spkiPins: ListProperty<String>

    @get:Input
    abstract val pinExpiration: Property<String>

    @get:Input
    abstract val allowLocalCleartext: Property<Boolean>

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun generate() {
        val host = relayHost.get().trim()
        val pins = spkiPins.get().map { it.trim() }.filter { it.isNotEmpty() }
        val expiration = pinExpiration.get().trim()
        val debugCleartext = allowLocalCleartext.get()

        val xml = buildString {
            appendLine("""<?xml version="1.0" encoding="utf-8"?>""")
            appendLine("<network-security-config>")
            appendLine("""    <base-config cleartextTrafficPermitted="false">""")
            appendLine("        <trust-anchors>")
            appendLine("""            <certificates src="system" />""")
            appendLine("        </trust-anchors>")
            appendLine("    </base-config>")
            if (host.isNotEmpty() && pins.isNotEmpty()) {
                appendLine("""    <domain-config cleartextTrafficPermitted="false">""")
                appendLine("""        <domain includeSubdomains="false">$host</domain>""")
                appendLine("""        <pin-set expiration="$expiration">""")
                pins.forEach { pin ->
                    appendLine("""            <pin digest="SHA-256">$pin</pin>""")
                }
                appendLine("        </pin-set>")
                appendLine("    </domain-config>")
            }
            if (debugCleartext) {
                appendLine("""    <domain-config cleartextTrafficPermitted="true">""")
                appendLine("""        <domain includeSubdomains="false">127.0.0.1</domain>""")
                appendLine("""        <domain includeSubdomains="false">localhost</domain>""")
                appendLine("""        <domain includeSubdomains="false">10.0.2.2</domain>""")
                appendLine("    </domain-config>")
            }
            appendLine("</network-security-config>")
        }

        val xmlDir = outputDir.get().asFile.resolve("xml")
        xmlDir.mkdirs()
        xmlDir.resolve("network_security_config.xml").writeText(xml, Charsets.UTF_8)
    }
}

val localProps = Properties().apply {
    val file = rootProject.file("local.properties")
    if (file.isFile) {
        file.inputStream().use { load(it) }
    }
}

fun resolveRelaySetting(gradlePropName: String, envName: String, defaultValue: String = ""): String {
    val fromGradle = providers.gradleProperty(gradlePropName).orNull
    if (fromGradle != null) return fromGradle.trim()
    val fromEnv = System.getenv(envName)
    if (fromEnv != null) return fromEnv.trim()
    return localProps.getProperty(gradlePropName)?.trim() ?: defaultValue
}

val rawRelayHost = resolveRelaySetting("zt.relay.host", "ZT_RELAY_HOST", "relay.example.com")
    .removePrefix("https://")
    .removePrefix("http://")
    .substringBefore("/")
    .ifBlank { "relay.example.com" }

require(Regex("^[A-Za-z0-9.-]+$").matches(rawRelayHost)) {
    "Invalid zt.relay.host value: $rawRelayHost"
}

val resolvedSpkiPins: List<String> = resolveRelaySetting("zt.relay.spkiPins", "ZT_RELAY_SPKI_PINS", "")
    .split(",", ";", "\n")
    .map { it.trim() }
    .filter { it.isNotEmpty() }
    .onEach { pin ->
        require(Regex("^[A-Za-z0-9+/=]{43,64}$").matches(pin)) {
            "Invalid SHA-256 Base64 SPKI pin format in zt.relay.spkiPins"
        }
    }

val resolvedPinExpiration = resolveRelaySetting("zt.relay.pinExpiration", "ZT_RELAY_PIN_EXPIRATION", "2030-01-01")
    .ifBlank { "2030-01-01" }
require(Regex("^\\d{4}-\\d{2}-\\d{2}$").matches(resolvedPinExpiration)) {
    "Invalid zt.relay.pinExpiration format (expected YYYY-MM-DD): $resolvedPinExpiration"
}

android {
    namespace = "net.zerotrust.sync"
    compileSdk = 35

    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
        buildConfigField("boolean", "HAS_RELAY_PINS", resolvedSpkiPins.isNotEmpty().toString())
        buildConfigField("String", "RELAY_PIN_EXPIRATION", "\"$resolvedPinExpiration\"")
        buildConfigField("String", "DEFAULT_RELAY_HOST", "\"$rawRelayHost\"")
        buildConfigField("String", "DEFAULT_RELAY_BASE_URL", "\"https://$rawRelayHost/api/sync\"")
    }

    buildFeatures {
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

androidComponents {
    onVariants { variant ->
        val isDebug = variant.buildType == "debug"
        val capName = variant.name.replaceFirstChar { it.uppercaseChar() }
        val genTask = tasks.register<GenerateNetworkSecurityConfigTask>("generate${capName}NetworkSecurityConfig") {
            relayHost.set(rawRelayHost)
            spkiPins.set(resolvedSpkiPins)
            pinExpiration.set(resolvedPinExpiration)
            allowLocalCleartext.set(isDebug)
        }
        variant.sources.res?.addGeneratedSourceDirectory(
            genTask,
            GenerateNetworkSecurityConfigTask::outputDir
        )
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(project(":core-crypto"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.kotlinx.coroutines.android)
    testImplementation(libs.junit)
    testImplementation(libs.org.json)
}
