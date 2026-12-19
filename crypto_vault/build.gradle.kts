import com.vanniktech.maven.publish.AndroidSingleVariantLibrary
import com.vanniktech.maven.publish.SonatypeHost
import org.gradle.kotlin.dsl.dependencyCheck
import java.util.Properties

plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.jetbrains.kotlin.android)
    alias(libs.plugins.vanniktech.maven.publish)
    alias(libs.plugins.ktlint)
    alias(libs.plugins.detekt)
    alias(libs.plugins.owasp.dependency.check)
}

android {
    namespace = "com.fadlurahmanfdev.crypto_vault"
    compileSdk = 34

    defaultConfig {
        minSdk = 24

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

ktlint {
    version.set(libs.versions.ktlint.get())
    android.set(true)
    ignoreFailures.set(false)
    reporters {
        reporter(org.jlleitschuh.gradle.ktlint.reporter.ReporterType.PLAIN)
        reporter(org.jlleitschuh.gradle.ktlint.reporter.ReporterType.HTML)
    }
    filter {
        exclude { it.file.path.contains("/build/") }
    }
}

detekt {
    buildUponDefaultConfig = true
    config.setFrom("$rootDir/config/detekt/detekt.yml")
    parallel = true
    source.setFrom("src/main/java", "src/main/kotlin", "src/test/java", "src/test/kotlin")
}

tasks.withType<io.gitlab.arturbosch.detekt.Detekt>().configureEach {
    jvmTarget = "17"
    reports {
        html.required.set(true)
        xml.required.set(true)
        sarif.required.set(true)
        txt.required.set(false)
        md.required.set(false)
    }
}

val secureProps = Properties()
val secureFile: File? = rootProject.file("secure.properties")
if (secureFile != null) {
    if (secureFile.exists()) {
        secureFile.inputStream().use { secureProps.load(it) }
    } else {
        throw Throwable("secure file ${secureFile.path} is not exist")
    }
} else {
    throw Throwable("secure file is missing")
}

// A blank key (CI jobs that only need the file to exist) is treated as no key.
val nvdApiKey: String? =
    (secureProps.getProperty("NVD_API_KEY") ?: System.getenv("NVD_API_KEY"))
        ?.takeIf { it.isNotBlank() }

dependencyCheck {
    failBuildOnCVSS = 7.0f // High and Critical fail the build
    failOnError = true // do not turn a broken scan into a pass
    formats = listOf("HTML", "SARIF")
    suppressionFile = "$rootDir/config/dependency-check/suppressions.xml"
    failBuildOnUnusedSuppressionRule = true // keep the suppression file clean
    nvd.apiKey = nvdApiKey
    nvd.delay = 6000
    analyzers.assemblyEnabled = false
    analyzers.kev.enabled = false
}

dependencies {
    implementation(libs.androidx.annotation)
    implementation(libs.tink.android)

    testImplementation(libs.junit)
    testImplementation(libs.robolectric)
    // Only to check HPKE against a second implementation.
    testImplementation(libs.bouncycastle)
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)
}

mavenPublishing {
    configure(
        AndroidSingleVariantLibrary(
            variant = "release",
            sourcesJar = true,
            publishJavadocJar = true,
        ),
    )
    publishToMavenCentral(SonatypeHost.CENTRAL_PORTAL)
    signAllPublications()

    coordinates("com.fadlurahmanfdev", "crypto_vault", "4.0.0")

    pom {
        name.set("Crypto Vault")
        description.set("Cryptography library, handle securely key using Android KeyStore")
        inceptionYear.set("2025")
        url.set("https://github.com/fadlurahmanfdev/kotlin_feature_crypto/")
        licenses {
            license {
                name.set("The Apache License, Version 2.0")
                url.set("http://www.apache.org/licenses/LICENSE-2.0.txt")
                distribution.set("http://www.apache.org/licenses/LICENSE-2.0.txt")
            }
        }
        developers {
            developer {
                id.set("fadlurahmanfdev")
                name.set("Taufik Fadlurahman Fajari")
                url.set("https://github.com/fadlurahmanfdev/")
            }
        }
        scm {
            url.set("https://github.com/fadlurahmanfdev/kotlin_feature_crypto/")
            connection.set("scm:git:git://github.com/fadlurahmanfdev/kotlin_feature_crypto.git")
            developerConnection.set("scm:git:ssh://git@github.com/fadlurahmanfdev/kotlin_feature_crypto.git")
        }
    }
}
