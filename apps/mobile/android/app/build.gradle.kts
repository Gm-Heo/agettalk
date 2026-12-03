plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

android {
    namespace = "io.initl.agettalk"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        // TODO: Specify your own unique Application ID (https://developer.android.com/studio/build/application-id.html).
        applicationId = "io.initl.agettalk"
        // API 29 (Android 10) is the first version whose platform TLS stack supports TLS 1.3 and
        // enables it by default. The bridge accepts nothing older. See ADR-0005.
        minSdk = 29
        targetSdk = flutter.targetSdkVersion
        // Uses the version code from pubspec.yaml. When using split APKs, 1000 * ABI_VERSION
        // is added automatically by Flutter. (https://developer.android.com/studio/build/configure-apk-splits#configure-APK-versions)
        // You can force using the value of versionCode by specifying the `-P force-version-code-ignoring-abi=true`
        // flag during build.
        versionCode = flutter.versionCode
        versionName = flutter.versionName
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    sourceSets {
        // Test-only PKI and TLS server, used by both the JVM and the instrumented tests.
        getByName("test").java.srcDir("src/sharedTest/kotlin")
        getByName("androidTest").java.srcDir("src/sharedTest/kotlin")
    }

    // The release build type has no signingConfig on purpose, and must never use the debug key.
    // Until a real one is set, `requireReleaseSigning` below stops release packaging.
}

// Without this, Flutter would copy an unsigned build to flutter-apk/app-release.apk, which looks
// like a real release.
val requireReleaseSigning = tasks.register("requireReleaseSigning") {
    doLast {
        val signing = project.extensions
            .getByType(com.android.build.api.dsl.ApplicationExtension::class.java)
            .buildTypes.getByName("release").signingConfig
        if (signing == null || signing.name == "debug") {
            throw GradleException(
                "Release signing is not configured. Set a release signingConfig (not the debug " +
                    "key) in android/app/build.gradle.kts, or build with --debug.",
            )
        }
    }
}
tasks.matching { it.name == "packageRelease" || it.name == "packageReleaseBundle" }
    .configureEach { dependsOn(requireReleaseSigning) }

androidComponents {
    onVariants { variant ->
        // Files that appear in several BouncyCastle jars. Test APK only: the app has none of them.
        variant.androidTest?.packaging?.resources?.excludes?.addAll(
            "META-INF/versions/9/OSGI-INF/MANIFEST.MF",
            "META-INF/LICENSE.md",
            "META-INF/NOTICE.md",
        )
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

// Opt-in: BridgeInteropTest runs this real Rust bridge, and is skipped without it (ADR-0005).
// Gradle cannot tell when the bridge has changed, so an earlier result must never be reused.
providers.gradleProperty("agettalk.bridgeExe").orNull?.let { exe ->
    tasks.withType<Test>().configureEach {
        systemProperty("agettalk.bridgeExe", exe)
        doNotTrackState("runs an external program")
    }
}

flutter {
    source = "../.."
}

dependencies {
    // WebSocket and HTTP client that accepts a custom SSLSocketFactory, so TLS stays in the
    // platform's Conscrypt, which can use Keystore keys. Exact version: WebSocketLimits.kt relies
    // on Response.socket, so rerun PinnedTlsTest after every update. 5.4.0 is the newest release
    // that supports compileSdk 36; 5.5.0 and later need 37.
    implementation("com.squareup.okhttp3:okhttp:5.4.0")

    // Pairing QR scan (QrScanner, QrDecoder). Exact versions. CameraX runs the camera and the
    // preview; ZXing core is only the pure-Java QR decoder (no ML Kit, no Play services, no
    // network). CameraX 1.5.3 is the newest release that needs only compileSdk 35 and does not
    // pull in camera2-pipe, Dagger and atomicfu (1.6.0 and later do). See THIRD_PARTY.md.
    implementation("androidx.camera:camera-core:1.5.3")
    implementation("androidx.camera:camera-camera2:1.5.3")
    implementation("androidx.camera:camera-lifecycle:1.5.3")
    implementation("androidx.camera:camera-view:1.5.3")
    implementation("com.google.zxing:core:3.5.4")

    // BouncyCastle is test-only. It builds test certificates and checks our CSRs independently.
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.bouncycastle:bcpkix-jdk18on:1.87")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("org.bouncycastle:bcpkix-jdk18on:1.87")
}
